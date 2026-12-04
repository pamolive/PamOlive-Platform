"""Build and verify the ACL runtime package with descriptor-based pathname wrappers."""

import argparse
import hashlib
import os
import shutil
import subprocess
from pathlib import Path
from urllib.request import HTTPRedirectHandler, build_opener

INPUTS = Path(__file__).with_name("acl-rebuild")
WORK = Path("/work")
BUILD_USER = 65534
VERSION = "2.4.0-1~pamolive13u2"
ELF_SHA256 = "757d5ad0db94369aa0ab70bd8a58610d1a66731cc63b07343e5e2f989e532a97"
PACKAGE = f"libacl1_{VERSION}_amd64.deb"
PACKAGE_SHA256 = "ab82eac1f01e7b3884c6c250bb1de60f897c1ecb529692bf6f2f21ab2009d11f"
PACKAGE_BYTES = 37824
PATCH = "pathname-compatibility-descriptors.patch"
PATCH_SHA256 = "da053e109dfaa362c2a8e7d67cbcc6c9fb6fc90b9633d2f349fb1a423cc1f894"
SDK = "libattr1-dev_2.5.2-3_amd64.deb"
SDK_SHA256 = "06acc61d52a21140886332fd1f34ee648dc49ef98e0cac74d173a666e6c3218a"
SDK_BYTES = 36496
SDK_URL = f"https://deb.debian.org/debian/pool/main/a/attr/{SDK}"


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify(path, size, digest):
    if (path.is_symlink() or not path.is_file() or path.stat().st_size != size
            or sha256(path) != digest):
        raise ValueError(f"Unexpected ACL material: {path.name}")
    return path


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("Unexpected Debian SDK redirect")


def acquire_sdk(directory):
    directory.mkdir()
    with build_opener(NoRedirect()).open(SDK_URL, timeout=40) as response:
        data = response.read(SDK_BYTES + 1)
    if len(data) != SDK_BYTES or hashlib.sha256(data).hexdigest() != SDK_SHA256:
        raise ValueError("The Debian attr SDK bytes differ")
    with (directory / SDK).open("xb") as stream:
        stream.write(data)


def build(source):
    status = Path("/proc/self/status").read_text()
    if (os.geteuid() != BUILD_USER or os.getegid() != BUILD_USER
            or "CapEff:\t0000000000000000" not in status
            or "NoNewPrivs:\t1" not in status):
        raise ValueError("ACL build needs an isolated, unprivileged user")
    for row in (INPUTS / "source.sha256").read_text(encoding="ascii").splitlines():
        digest, name = row.split()
        path = source / name
        if Path(name).name != name or path.is_symlink() or sha256(path) != digest:
            raise ValueError(f"Unexpected ACL source material: {name}")
    patch = INPUTS / PATCH
    if patch.is_symlink() or sha256(patch) != PATCH_SHA256:
        raise ValueError("The ACL pathname patch differs")
    tree = WORK / "acl"
    subprocess.run(["dpkg-source", "-x", source / "acl_2.4.0-1.dsc", tree], check=True, timeout=90)
    patches = tree / "debian/patches"
    shutil.copyfile(patch, patches / PATCH)
    with (patches / "series").open("a", encoding="utf-8") as series:
        series.write(f"\n{PATCH}\n")
    changelog = tree / "debian/changelog"
    original = changelog.read_bytes()
    if not original.startswith(b"acl (2.4.0-1) "):
        raise ValueError("Unexpected ACL Debian source version")
    changelog.write_bytes((
        f"acl ({VERSION}) trixie; urgency=medium\n\n"
        "  * Qualify descriptor-based handling for pathname compatibility wrappers.\n\n"
        " -- PamOlive Local Qualification <qualification@example.invalid>"
        "  Tue, 01 Dec 2026 23:00:00 +0000\n\n"
    ).encode() + original)
    env = dict(os.environ, HOME=str(WORK), LC_ALL="C.UTF-8", DEB_BUILD_OPTIONS="parallel=1")
    subprocess.run(["dpkg-checkbuilddeps", "-B", "-a", "amd64"], cwd=tree, check=True, timeout=30)
    subprocess.run(["dpkg-buildpackage", "-B", "-us", "-uc", "-j1"], cwd=tree,
                   check=True, timeout=900, env=env)
    verify(WORK / PACKAGE, PACKAGE_BYTES, PACKAGE_SHA256)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("command", choices=("acquire-sdk", "install-sdk", "build", "install"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    if args.command == "acquire-sdk":
        acquire_sdk(args.directory)
    elif args.command == "build":
        build(args.directory)
    else:
        sdk = args.command == "install-sdk"
        name, size, digest = (SDK, SDK_BYTES, SDK_SHA256) if sdk else (
            PACKAGE, PACKAGE_BYTES, PACKAGE_SHA256,
        )
        path = verify(args.directory / name, size, digest)
        subprocess.run(["dpkg", "--install", path], check=True, timeout=90)
        if subprocess.check_output(["dpkg", "--audit"], timeout=30).strip():
            raise ValueError("Incomplete ACL package transaction")


if __name__ == "__main__":
    main()
