"""Rebuild the pinned cryptography wheel against the reviewed OpenSSL SDK."""

import json
import os
import re
import subprocess
import sys
import tarfile
import tomllib
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, build_opener

from deploy import cryptography_wheel, native_inventory, python_materials

ROOT = Path(__file__).resolve().parent
MATERIALS = Path("/cryptography-materials")
WORK = Path("/work")
OUTPUT = Path("/cryptography-output")
SOURCE_NAME = "cryptography-50.0.2.tar.gz"
ALLOWED = {
    "deb": ("deb.debian.org", "/debian/pool/main/", ".deb"),
    "crate": ("static.crates.io", "/crates/", ".crate"),
    "tool": ("files.pythonhosted.org", "/packages/", ".whl"),
    "source": ("files.pythonhosted.org", "/packages/", ".tar.gz"),
}
EXPECTED = {"deb": 38, "crate": 32, "tool": 4, "source": 1}
require = python_materials.require


def rows():
    records = {}
    for line in (ROOT / "materials.lock").read_text(encoding="ascii").splitlines():
        role, digest, size, url = line.split()
        host, prefix, extension = ALLOWED[role]
        parsed = urlsplit(url)
        name = Path(parsed.path).name
        require(
            parsed.scheme == "https"
            and parsed.netloc == host
            and not parsed.query
            and not parsed.fragment
            and parsed.path.startswith(prefix)
            and re.fullmatch(r"[A-Za-z0-9._+~/\-]+", parsed.path)
            and name.endswith(extension)
            and name not in records,
            "cryptography_material_origin",
        )
        require(all(part not in ("", ".", "..") for part in parsed.path[1:].split("/")),
                "cryptography_material_path")
        python_materials.digest(digest)
        require(0 < int(size) <= 64 * 1024**2, "cryptography_material_size")
        records[name] = {"role": role, "sha256": digest, "size": int(size), "url": url}
    require(
        len(records) == sum(EXPECTED.values())
        and all(
            sum(row["role"] == role for row in records.values()) == count
            for role, count in EXPECTED.items()
        )
        and records[SOURCE_NAME]["role"] == "source",
        "cryptography_material_set",
    )
    return records


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def acquire():
    MATERIALS.mkdir()
    opener = build_opener(NoRedirect())
    for name, row in rows().items():
        with opener.open(row["url"], timeout=45) as stream:
            data = stream.read(row["size"] + 1)
        require(
            len(data) == row["size"] and python_materials.sha(data) == row["sha256"],
            "cryptography_material_hash",
        )
        with (MATERIALS / name).open("xb") as stream:
            stream.write(data)


def material(name, row):
    path = MATERIALS / name
    require(
        path.is_file()
        and not path.is_symlink()
        and path.stat().st_size == row["size"]
        and python_materials.sha(path.read_bytes()) == row["sha256"],
        "cryptography_material_hash",
    )
    return path


def install_sdk():
    from deploy import openssl_trixie_materials as ssl

    ssl_packages = Path("/openssl-packages")
    ssl.verify_packages(ssl_packages, sdk=True, materials=ssl.RELEASE)
    archives = [material(name, row) for name, row in rows().items() if row["role"] == "deb"]
    archives.extend(
        ssl_packages / f"{name}_{ssl.RELEASE.VERSION}_amd64.deb"
        for name in (*ssl.RUNTIME_PACKAGES, *ssl.SDK_PACKAGES)
    )
    subprocess.run(
        [
            "apt-get",
            "--no-install-recommends",
            "--no-remove",
            "-y",
            "-o",
            "Dir::Etc::sourcelist=/dev/null",
            "-o",
            "Dir::Etc::sourceparts=-",
            "install",
            *archives,
        ],
        check=True,
        timeout=300,
    )


def unpack(source, directory, prefix):
    with tarfile.open(source, "r:gz") as archive:
        entries = archive.getmembers()
        require(
            len(entries) <= 10_000 and sum(row.size for row in entries) <= 32 * 1024**2,
            "cryptography_source_budget",
        )
        seen = set()
        for entry in entries:
            name = entry.name.rstrip("/")
            python_materials.safe_path(name)
            require(
                name not in seen
                and (name == prefix or name.startswith(prefix + "/"))
                and (entry.isfile() or entry.isdir()),
                "cryptography_source_entry",
            )
            seen.add(name)
        archive.extractall(directory, filter="data")


def vendor(project, records):
    lock = (project / "Cargo.lock").read_bytes()
    expected = "98778208027ce05bfff0db88c290f28355eb20e685f0c728775359fb91a1a4c4"
    require(python_materials.sha(lock) == expected, "cryptography_cargo_lock")
    entries = [row for row in tomllib.loads(lock.decode())["package"] if "source" in row]
    pinned = {
        f"{row['name']}-{row['version']}.crate": row["checksum"]
        for row in entries
        if row["source"] == "registry+https://github.com/rust-lang/crates.io-index"
    }
    require(
        len(pinned) == len(entries) == EXPECTED["crate"]
        and pinned
        == {name: row["sha256"] for name, row in records.items() if row["role"] == "crate"},
        "cryptography_cargo_registry",
    )
    target = WORK / "vendor"
    target.mkdir()
    for filename, digest in sorted(pinned.items()):
        crate = filename.removesuffix(".crate")
        unpack(material(filename, records[filename]), target, crate)
        folder = target / crate
        hashes = {
            path.relative_to(folder).as_posix(): python_materials.sha(path.read_bytes())
            for path in folder.rglob("*")
            if path.is_file()
        }
        (folder / ".cargo-checksum.json").write_text(
            json.dumps({"files": hashes, "package": digest}), encoding="ascii"
        )
    cargo_home = WORK / "cargo"
    cargo_home.mkdir()
    (cargo_home / "config.toml").write_text(
        '[source.crates-io]\nreplace-with = "pamolive-vendored"\n'
        '[source.pamolive-vendored]\ndirectory = "/work/vendor"\n',
        encoding="ascii",
    )
    return cargo_home


def build():
    require(
        os.geteuid() == 65534
        and sys.version_info[:3] == (3, 12, 16)
        and "CapEff:\t0000000000000000" in Path("/proc/self/status").read_text(),
        "cryptography_build_profile",
    )
    records = rows()
    project = WORK / "cryptography-50.0.2"
    unpack(material(SOURCE_NAME, records[SOURCE_NAME]), WORK, project.name)
    venv = WORK / "env"
    temporary = WORK / "tmp"
    temporary.mkdir(mode=0o700)
    os.environ.update(HOME=str(WORK), PIP_CONFIG_FILE="/dev/null", TMPDIR=str(temporary))
    subprocess.run([sys.executable, "-m", "venv", venv], check=True, timeout=60)
    lock = WORK / "build-tools.lock"
    with lock.open("x", encoding="ascii") as output:
        for name, row in records.items():
            if row["role"] == "tool":
                output.write(f"{material(name, row).as_uri()} --hash=sha256:{row['sha256']}\n")
    py = venv / "bin/python"
    subprocess.run(
        [
            py,
            "-m",
            "pip",
            "--isolated",
            "--disable-pip-version-check",
            "install",
            "--no-index",
            "--only-binary=:all:",
            "--no-deps",
            "--require-hashes",
            "-r",
            lock,
        ],
        check=True,
        timeout=120,
    )
    subprocess.run([py, "-m", "pip", "check"], check=True, timeout=15)
    lib = "/usr/lib/x86_64-linux-gnu"
    os.environ.update(
        CARGO_HOME=str(vendor(project, records)),
        CARGO_NET_OFFLINE="true",
        CARGO_BUILD_JOBS="1",
        OPENSSL_NO_VENDOR="1",
        OPENSSL_STATIC="0",
        OPENSSL_INCLUDE_DIR="/usr/include",
        OPENSSL_LIB_DIR=lib,
        PKG_CONFIG_LIBDIR=lib + "/pkgconfig",
    )
    require(
        subprocess.check_output(["pkgconf", "--modversion", "openssl"], timeout=10).strip()
        == b"3.5.10",
        "cryptography_build_openssl",
    )
    raw = WORK / "wheels"
    raw.mkdir()
    subprocess.run(
        [
            venv / "bin/maturin",
            "build",
            "--release",
            "--locked",
            "--offline",
            "--compatibility",
            "linux",
            "--auditwheel",
            "skip",
            "--interpreter",
            py,
            "--out",
            raw,
        ],
        cwd=project,
        check=True,
        timeout=1500,
    )
    (source,) = raw.glob("*.whl")
    result = OUTPUT / cryptography_wheel.FILENAME
    cryptography_wheel.normalize(source, result)
    proof = json.loads((ROOT / "qualification.json").read_bytes())
    require(
        python_materials.sha(result.read_bytes()) == proof["wheel_sha256"],
        "cryptography_reproducible_wheel",
    )
    import zipfile

    with zipfile.ZipFile(result) as wheel:
        binary = wheel.read("cryptography/hazmat/bindings/_rust.abi3.so")
    linkage = native_inventory.elf_dynamic(binary, observe_needed=True)
    require(
        python_materials.sha(binary) == proof["extension_sha256"]
        and linkage is not None
        and not linkage["rpath"]
        and not linkage["runpath"]
        and {"libssl.so.3", "libcrypto.so.3"} <= set(linkage["needed"]),
        "cryptography_release_linkage",
    )


if __name__ == "__main__":
    {"acquire": acquire, "install-sdk": install_sdk, "build": build}[sys.argv[1]]()
