"""Rebuild the four admitted Linux Python wheels against verified SDK inputs."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tarfile
import tomllib
from collections import Counter
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from time import monotonic
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, build_opener
from zipfile import ZipFile

RECIPE = Path(__file__).parent
ROOT = Path("/app")
GCC_RECIPE = ROOT / "deploy/gcc-consumer-rebuild"
GCC_MATERIALS = Path("/gcc-materials")
UID = 65534
HOME = Path("/tmp/lab-user")
CARGO_HOME = Path("/tmp/lab-cargo")
VENDOR = Path("/tmp/source-vendor")
RUST = Path("/tmp/rust-1.88")
SOURCES = Path("/tmp/pamolive-source")
VENV = Path("/tmp/wheel-lab")
WHEELS = Path("/wheel-output")
PROJECTS = {"cffi": "2.1.1", "websockets": "17.4", "bcrypt": "5.0.0", "cbor2": "6.2.1"}
CARGO_LOCKS = {"bcrypt": "src/_bcrypt/Cargo.lock", "cbor2": "rust/Cargo.lock"}
CRATES_REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
FFI = "libffi-dev_3.4.8-2_amd64.deb"
RUST_COMPONENTS = tuple(
    f"{name}-1.88.0-x86_64-unknown-linux-gnu" for name in ("cargo", "rustc", "rust-std")
)
TOOLS = {
    "packaging-26.3-py3-none-any.whl",
    "semantic_version-2.10.0-py2.py3-none-any.whl",
    "setuptools-84.2.1-py3-none-any.whl",
    "setuptools_rust-1.12.0-py3-none-any.whl",
    "setuptools_scm-8.3.1-py3-none-any.whl",
    "wheel-0.48.0-py3-none-any.whl",
}
ORIGINS = {
    "source": ("files.pythonhosted.org", "/packages/", ".tar.gz"),
    "tool": ("files.pythonhosted.org", "/packages/", ".whl"),
    "crate": ("static.crates.io", "/crates/", ".crate"),
    "rust-toolchain": ("static.rust-lang.org", "/dist/2025-06-26/", ".tar.xz"),
    "deb": ("deb.debian.org", "/debian/pool/main/libf/libffi/", ".deb"),
}
SHA256 = re.compile(r"[0-9a-f]{64}")
SAFE = re.compile(r"[A-Za-z0-9_.+~-]+")
SITE = "/usr/local/lib/python3.12/site-packages/"


@dataclass(frozen=True)
class Material:
    role: str
    digest: str
    size: int
    url: str


def load_materials(lock):
    results = {}
    for line in lock.read_text(encoding="ascii").splitlines():
        role, digest, length, url = line.split()
        host, prefix, extension = ORIGINS[role]
        parsed = urlsplit(url)
        parts = parsed.path[1:].split("/")
        name = parts[-1]
        if (
            parsed.scheme != "https" or parsed.netloc != host
            or parsed.query or parsed.fragment or not parsed.path.startswith(prefix)
            or any(not SAFE.fullmatch(part) or part in {".", ".."} for part in parts)
            or not name.endswith(extension) or name in results or not SHA256.fullmatch(digest)
            or not re.fullmatch(r"[1-9][0-9]{0,8}", length) or int(length) > 96 * 1024**2
        ):
            raise ValueError(f"Invalid native-wheel material: {name}")
        results[name] = Material(role, digest, int(length), url)
    closed_roles = {
        "source": {f"{name}-{version}.tar.gz" for name, version in PROJECTS.items()},
        "tool": TOOLS,
        "rust-toolchain": {name + ".tar.xz" for name in RUST_COMPONENTS},
        "deb": {FFI},
    }
    if Counter(row.role for row in results.values()) != (
        {role: len(names) for role, names in closed_roles.items()} | {"crate": 67}
    ) or any(
        names != {name for name, row in results.items() if row.role == role}
        for role, names in closed_roles.items()
    ):
        raise ValueError("Incomplete native-wheel material set")
    return results


def digest_file(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify_materials(materials, directory):
    if directory.is_symlink() or {path.name for path in directory.iterdir()} != materials.keys():
        raise ValueError("The material directory is not closed")
    for name, row in materials.items():
        path = directory / name
        if (
            path.is_symlink() or not path.is_file()
            or path.stat().st_size != row.size or digest_file(path) != row.digest
        ):
            raise ValueError(f"Unexpected material identity: {name}")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def acquire(materials, directory):
    directory.mkdir()
    opener = build_opener(NoRedirect())
    deadline = monotonic() + 900
    for name, row in sorted(materials.items()):
        with opener.open(row.url, timeout=30) as response, (directory / name).open("xb") as stream:
            remaining = row.size
            while remaining:
                block = response.read(min(remaining, 1024**2))
                if not block or monotonic() > deadline:
                    raise ValueError(f"Incomplete or overdue transfer: {name}")
                stream.write(block)
                remaining -= len(block)
            if response.read(1):
                raise ValueError(f"Oversized transfer: {name}")
    verify_materials(materials, directory)


def unpack(source, destination, prefix, size_limit):
    with tarfile.open(source) as archive:
        seen, members, size = set(), [], 0
        for item in archive:
            parts = PurePosixPath(item.name.rstrip("/")).parts
            if (
                not parts or parts[0] != prefix or ".." in parts or "\\" in item.name
                or parts in seen or not (item.isfile() or item.isdir())
                or item.mode & 0o7000 or not 0 <= item.size <= size_limit
            ):
                raise ValueError(f"Unsafe archive member in {source.name}: {item.name}")
            seen.add(parts)
            members.append(item)
            size += item.size
            if len(members) > 10_000 or size > size_limit:
                raise ValueError(f"Archive exceeds unpack budget: {source.name}")
        archive.extractall(destination, members=members, filter="data")


def project_source(directory, name):
    prefix = f"{name}-{PROJECTS[name]}"
    return directory / (prefix + ".tar.gz"), prefix


def cargo_materials(materials, directory):
    expected = {}
    local_names = {"bcrypt": "bcrypt-rust", "cbor2": "cbor2"}
    for name, lock_path in CARGO_LOCKS.items():
        source, prefix = project_source(directory, name)
        with tarfile.open(source) as archive:
            lock = archive.getmember(f"{prefix}/{lock_path}")
            if not lock.isfile() or not 0 < lock.size <= 128 * 1024:
                raise ValueError(f"Unexpected Cargo lock: {name}")
            with archive.extractfile(lock) as stream:
                packages = tomllib.loads(stream.read().decode("utf-8"))["package"]
        local = [row for row in packages if "source" not in row]
        if len(local) != 1 or local[0]["name"] != local_names[name]:
            raise ValueError(f"Unexpected local Cargo packages: {name}")
        for row in packages:
            if "source" not in row:
                continue
            package, version, digest = (row[key] for key in ("name", "version", "checksum"))
            if (
                row["source"] != CRATES_REGISTRY or not SAFE.fullmatch(package)
                or not SAFE.fullmatch(version) or not SHA256.fullmatch(digest)
            ):
                raise ValueError(f"Unexpected Cargo dependency: {package}")
            filename = f"{package}-{version}.crate"
            if expected.setdefault(filename, digest) != digest:
                raise ValueError(f"Conflicting Cargo dependency: {package}")
    locked = {name: row.digest for name, row in materials.items() if row.role == "crate"}
    if expected != locked:
        raise ValueError("The Cargo dependencies do not match the reviewed materials")
    return expected


def build_environment():
    return {
        "HOME": str(HOME),
        "PATH": f"{RUST}/bin:/usr/local/bin:/usr/bin:/bin",
        "LC_ALL": "C.UTF-8",
        "PIP_CONFIG_FILE": "/dev/null",
        "CARGO_HOME": str(CARGO_HOME),
        "CARGO_NET_OFFLINE": "true",
        "CARGO_BUILD_JOBS": "1",
        "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER": "/usr/bin/gcc-14",
        "CC": "/usr/bin/gcc-14",
        "CXX": "/usr/bin/g++-14",
        "SOURCE_DATE_EPOCH": "1782864000",
        "PYTHONHASHSEED": "0",
        "CFLAGS": "-O2 -g0 -ffile-prefix-map=/tmp/pamolive-source=/src",
        "RUSTFLAGS": (
            "--remap-path-prefix=/tmp/pamolive-source=/src "
            "--remap-path-prefix=/tmp/source-vendor=/vendor"
        ),
    }


def install_gcc_sdk():
    script = (
        "from pathlib import Path\n"
        "from build import install_corrected_header\n"
        "from materials import load_materials\n"
        "from native import verify_sdk\n"
        f"install_corrected_header(load_materials(), Path({str(GCC_MATERIALS)!r}))\n"
        "verify_sdk()\n"
    )
    subprocess.run(
        [sys.executable, "-B", "-P", "-c", script],
        check=True, timeout=120, env=build_environment() | {"PYTHONPATH": f"{ROOT}:{GCC_RECIPE}"},
    )


def prepare(materials, directory):
    if os.getuid() != 0:
        raise ValueError("Native-wheel preparation requires the isolated builder root")
    verify_materials(materials, directory)
    subprocess.run(["dpkg", "--install", directory / FFI], check=True, timeout=120)
    if subprocess.check_output(["dpkg", "--audit"], timeout=30).strip():
        raise ValueError("Unconfigured native-wheel SDK dependencies")
    install_gcc_sdk()

    VENDOR.mkdir()
    for name, digest in sorted(cargo_materials(materials, directory).items()):
        prefix = name.removesuffix(".crate")
        unpack(directory / name, VENDOR, prefix, 48 * 1024**2)
        folder = VENDOR / prefix
        files = {
            path.relative_to(folder).as_posix(): digest_file(path)
            for path in sorted(folder.rglob("*")) if path.is_file()
        }
        (folder / ".cargo-checksum.json").write_text(
            json.dumps({"files": files, "package": digest}), encoding="ascii",
        )
    for path in (HOME, CARGO_HOME, WHEELS):
        path.mkdir(mode=0o755)
        os.chown(path, UID, UID)
    (CARGO_HOME / "config.toml").write_text(
        '[source.crates-io]\nreplace-with = "local-vendor"\n'
        '[source.local-vendor]\ndirectory = "/tmp/source-vendor"\n',
        encoding="ascii",
    )
    with TemporaryDirectory(prefix="native-wheel-rust-") as work:
        scratch = Path(work)
        for component in RUST_COMPONENTS:
            unpack(directory / (component + ".tar.xz"), scratch, component, 420 * 1024**2)
            subprocess.run(
                [
                    "sh", scratch / component / "install.sh", f"--prefix={RUST}",
                    "--disable-ldconfig",
                ],
                check=True, timeout=120,
            )
    print("GCC, libffi and Cargo SDK inputs verified")


def verify_wheels(directory):
    profile = json.loads((RECIPE / "qualification.json").read_bytes())
    if profile["schema"] != "pamolive.rebuilt-native-python/1" or (
        {name: row["version"] for name, row in profile["projects"].items()} != PROJECTS
    ):
        raise ValueError("Unexpected native-wheel qualification profile")
    expected = {
        f"{name}-{version}-cp312-cp312-linux_x86_64.whl": profile["projects"][name]
        for name, version in PROJECTS.items()
    }
    if directory.is_symlink() or {path.name for path in directory.iterdir()} != expected.keys():
        raise ValueError("Unexpected rebuilt wheel closure")
    for filename, row in expected.items():
        wheel = directory / filename
        native = row["native_path"].removeprefix(SITE)
        if (
            wheel.is_symlink() or not wheel.is_file() or digest_file(wheel) != row["wheel_sha256"]
            or native == row["native_path"]
        ):
            raise ValueError(f"Rebuilt wheel differs from the reviewed bytes: {filename}")
        with ZipFile(wheel) as archive:
            elf = archive.read(native)
            if (
                not elf.startswith(b"\x7fELF")
                or hashlib.sha256(elf).hexdigest() != row["native_sha256"]
            ):
                raise ValueError(f"Unexpected native payload: {filename}")


def build(materials, directory):
    status = Path("/proc/self/status").read_text(encoding="ascii")
    if (
        os.getuid() != UID or os.getgid() != UID or os.getgroups()
        or "CapEff:\t0000000000000000\n" not in status or "NoNewPrivs:\t1\n" not in status
    ):
        raise ValueError("Native wheels must be built as UID 65534 without elevated privileges")
    verify_materials(materials, directory)
    env = build_environment()
    subprocess.run([sys.executable, "-m", "venv", VENV], env=env, check=True, timeout=120)
    python = VENV / "bin/python"
    pip = [python, "-m", "pip", "--isolated", "--disable-pip-version-check"]
    tool_lock = HOME / "requirements-build.lock"
    tool_lock.write_text("".join(
        f"{(directory / name).as_uri()} --hash=sha256:{materials[name].digest}\n"
        for name in sorted(TOOLS)
    ), encoding="ascii")
    subprocess.run(
        [*pip, "install", "--no-index", "--no-deps", "--require-hashes", "-r", tool_lock],
        env=env, check=True, timeout=120,
    )
    SOURCES.mkdir()
    for name in PROJECTS:
        source, prefix = project_source(directory, name)
        unpack(source, SOURCES, prefix, 32 * 1024**2)
        subprocess.run(
            [*pip, "wheel", "--no-index", "--no-deps", "--no-build-isolation",
             "--wheel-dir", WHEELS, SOURCES / prefix],
            cwd=SOURCES, env=env, check=True, timeout=900,
        )
    verify_wheels(WHEELS)
    subprocess.run(
        [*pip, "install", "--no-index", "--no-deps", *sorted(WHEELS.iterdir())],
        env=env, check=True, timeout=120,
    )
    smoke = """\
import bcrypt
import cbor2
import cbor2._cbor2
import _cffi_backend
import websockets.speedups
payload = {"test": [1, 2, 3]}
password = b"native-wheel-test"
assert bcrypt.checkpw(password, bcrypt.hashpw(password, bcrypt.gensalt(rounds=4)))
assert cbor2.loads(cbor2.dumps(payload)) == payload
assert _cffi_backend.__version__ == "2.1.1"
assert websockets.speedups.apply_mask(b"\\x08\\x16", b"\\x01\\x10\\x00\\x00") == b"\\x09\\x06"
"""
    subprocess.run([python, "-c", smoke], env=env, check=True, timeout=30)
    print("Four reviewed Linux wheel hashes, ELF digests and native imports verified")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument(
        "action", choices=("acquire", "prepare", "build", "verify-materials", "verify-wheels"),
    )
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    directory = args.directory.absolute()
    if args.action == "verify-wheels":
        verify_wheels(directory)
        return
    os.umask(0o022)
    actions = {"acquire": acquire, "prepare": prepare, "build": build,
               "verify-materials": verify_materials}
    actions[args.action](load_materials(RECIPE / "materials.lock"), directory)


if __name__ == "__main__":
    main()
