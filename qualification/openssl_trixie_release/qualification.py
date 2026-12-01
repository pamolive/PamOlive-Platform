"""Build the pinned OpenSSL release with the Debian overlay on the product base."""

import hashlib
import json
import re
import shutil
import subprocess
import sys
from email.parser import BytesParser
from pathlib import Path
from urllib.request import HTTPRedirectHandler, build_opener

ROOT = Path(__file__).resolve().parent
INPUTS = Path("/materials")
WORK = Path("/work")
RESULT = Path("/evidence")
DEBIAN = "https://deb.debian.org/debian/"
UPSTREAM = "https://github.com/openssl/openssl/releases/download/openssl-3.5.10/"
BASELINE = "3.5.9-1~deb13u1"
RELEASE = "3.5.10-1~deb13u0+pamolive1"
PACKAGES = ("libssl3t64", "libssl-dev", "openssl", "openssl-provider-legacy")
SOURCE = "openssl-3.5.10.tar.gz"
OVERLAY = f"openssl_{BASELINE}.debian.tar.xz"
SAFE_PATH = re.compile(r"(?:pool/main/[\w.+~-]+/[\w.+~-]+/)?[\w.+~%-]+(?:\.deb|\.xz|\.gz)")
SUM = re.compile(r"[a-f0-9]{64}")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def materials():
    rows = {}
    for line in (ROOT / "materials.lock").read_text(encoding="ascii").splitlines():
        scope, digest, size, source = line.split()
        name = Path(source).name
        require(
            SAFE_PATH.fullmatch(source) and SUM.fullmatch(digest) and name not in rows,
            "invalid material identity",
        )
        require(
            scope in ("compiler", "stock", "source") and 0 < int(size) <= 64 * 1024**2,
            "invalid material role or size",
        )
        require(source.startswith("pool/main/") or source == SOURCE, "unapproved material origin")
        rows[name] = (scope, digest, int(size), source)
    require(
        len(rows) == 97 and sum(row[0] == "compiler" for row in rows.values()) == 91,
        "incomplete build material set",
    )
    require(
        {name for name, row in rows.items() if row[0] == "source"} == {SOURCE, OVERLAY},
        "incomplete source material set",
    )
    require(
        {name for name, row in rows.items() if row[0] == "stock"}
        == {f"{name}_{BASELINE}_amd64.deb" for name in PACKAGES},
        "invalid stock package set",
    )
    return rows


class ReleaseRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        require(
            req.full_url.startswith(UPSTREAM)
            and newurl.startswith(
                (
                    "https://release-assets.githubusercontent.com/",
                    "https://objects.githubusercontent.com/",
                )
            ),
            "unexpected public material redirect",
        )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def acquire():
    opener = build_opener(ReleaseRedirect())
    for name, (_, digest, size, source) in materials().items():
        url = (UPSTREAM if name == SOURCE else DEBIAN) + source
        with opener.open(url, timeout=40) as response:
            raw = response.read(size + 1)
        require(
            len(raw) == size and hashlib.sha256(raw).hexdigest() == digest,
            f"download identity changed: {name}",
        )
        with (INPUTS / name).open("xb") as stream:
            stream.write(raw)


def selected(*scopes):
    result = []
    for name, (scope, digest, size, _) in materials().items():
        if scope in scopes:
            path = INPUTS / name
            require(
                path.is_file()
                and not path.is_symlink()
                and path.stat().st_size == size
                and sha(path) == digest,
                f"material bytes changed: {name}",
            )
            result.append(str(path))
    return result


def install_stock():
    # The Docker stage has no network and passes only verified absolute archives.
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
            *selected("compiler", "stock"),
        ],
        check=True,
        timeout=270,
    )


def build_checksums(path):
    metadata = BytesParser().parsebytes(path.read_bytes(), headersonly=True)
    require(
        metadata["Version"] == RELEASE and "amd64" in metadata["Architecture"].split(),
        "Debian binary build identity mismatch",
    )
    result = {}
    for line in metadata["Checksums-Sha256"].splitlines():
        if line.strip():
            digest, size, name = line.split()
            require(SUM.fullmatch(digest) and name not in result, "invalid Debian build record")
            result[name] = (digest, int(size))
    return result


def build():
    selected("source")
    subprocess.run(
        ["tar", "-xzf", str(INPUTS / SOURCE), "--no-same-owner", "-C", str(WORK)],
        check=True,
        timeout=30,
    )
    source = WORK / "openssl-3.5.10"
    require(not (source / "debian").exists(), "unexpected Debian overlay in upstream release")
    subprocess.run(
        ["tar", "-xJf", str(INPUTS / OVERLAY), "--no-same-owner", "-C", str(source)],
        check=True,
        timeout=10,
    )
    changelog = source / "debian/changelog"
    header = (
        f"openssl ({RELEASE}) trixie; urgency=medium\n\n"
        "  * Build the official OpenSSL 3.5.10 maintenance release.\n\n"
        " -- PamOlive Build <pamolive-automation@users.noreply.github.com>"
        "  Tue, 01 Dec 2026 00:00:00 +0000\n\n"
    )
    changelog.write_bytes(header.encode("ascii") + changelog.read_bytes())
    subprocess.run(["quilt", "push", "-a"], cwd=source, check=True, timeout=20)
    subprocess.run(["dpkg-checkbuilddeps", "-B", "-a", "amd64"], cwd=source, check=True, timeout=8)
    log = WORK / "debian-build.log"
    with log.open("xb") as output:
        result = subprocess.run(
            ["dpkg-buildpackage", "-B", "-us", "-uc", "-j2"],
            cwd=source,
            stdout=output,
            stderr=subprocess.STDOUT,
            timeout=3000,
            check=False,
        )
    require(log.stat().st_size <= 32 * 1024**2, "OpenSSL build log exceeds evidence budget")
    lines = log.read_text(encoding="utf-8", errors="replace")
    require(result.returncode == 0, lines[-1800:])
    reports = re.findall(r"(?m)^Files=(\d+),\s*Tests=(\d+),[^\n]*\nResult: (\w+)\s*$", lines)
    require(
        len(reports) == len(re.findall(r"(?m)^Result:", lines))
        and all(status == "PASS" and int(tests) > 0 for _, tests, status in reports)
        and sum(int(files) >= 300 and int(tests) >= 4000 for files, tests, _ in reports) == 1
        and not re.search(r"(?m)^Skipping tests\s*$", lines),
        "incomplete Debian OpenSSL TAP",
    )
    built = WORK / f"openssl_{RELEASE}_amd64.buildinfo"
    changes = WORK / f"openssl_{RELEASE}_amd64.changes"
    inventories = (build_checksums(built), build_checksums(changes))
    packages = {}
    for name in PACKAGES:
        archive = WORK / f"{name}_{RELEASE}_amd64.deb"
        identity = (sha(archive), archive.stat().st_size)
        require(
            all(index.get(archive.name) == identity for index in inventories),
            f"incomplete Debian package: {name}",
        )
        packages[name] = {"sha256": identity[0], "bytes": identity[1]}
        shutil.copyfile(archive, RESULT / archive.name)
    for path in (built, changes, log):
        shutil.copyfile(path, RESULT / path.name)
    report = {
        "source": SOURCE,
        "version": RELEASE,
        "packages": packages,
        "test_counts": reports,
        "build_log_sha256": sha(log),
        "material_lock_sha256": sha(ROOT / "materials.lock"),
    }
    (RESULT / "build.json").write_text(json.dumps(report, indent=2) + "\n", encoding="ascii")


def observe(version, output):
    import ssl

    sys.path.insert(0, str(ROOT))
    from check import LIB, LIBRARIES, capture

    files = [Path("/usr/bin/openssl"), LIB / "ossl-modules/legacy.so"]
    observed = {
        "version": version,
        "libraries": capture(version),
        "openssl_runtime": ssl.OPENSSL_VERSION,
        "providers": {str(path): sha(path) for path in files},
    }
    if version == RELEASE:
        prior = json.loads((RESULT / "stock.json").read_bytes())["libraries"]
        for name in LIBRARIES:
            current = observed["libraries"][name]
            require(
                current["symbols"] == prior[name]["symbols"]
                and current["sha256"] != prior[name]["sha256"],
                "OpenSSL release ABI mismatch",
            )
        require(
            observed["openssl_runtime"].startswith("OpenSSL 3.5.10 "), "unexpected OpenSSL loaded"
        )
    (RESULT / output).write_text(json.dumps(observed, sort_keys=True) + "\n", encoding="ascii")


if __name__ == "__main__":
    actions = {
        "acquire": acquire,
        "install-stock": install_stock,
        "build": build,
        "observe-stock": lambda: observe(BASELINE, "stock.json"),
        "observe-release": lambda: observe(RELEASE, "release.json"),
    }
    actions[sys.argv[1]]()
