"""Rebuild the three Trixie consumers against the reviewed GCC header."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from email.parser import BytesParser
from pathlib import Path
from tempfile import TemporaryDirectory

from materials import LOCK, load_materials, verify_material

from deploy import openssl_trixie_materials as openssl

BUILD_USER = 65534
WORK = Path("/work")
LIB = Path("/usr/lib/x86_64-linux-gnu")
HEADER = Path("/usr/include/c++/14/ext/pb_ds/detail/binary_heap_/erase_fn_imps.hpp")
ORIGINAL_HEADER = "eba1a715a0b15b2df92a9a8c8e65ae6c584c0ad6f1f74526f0c38c0927b9a0e0"
FIXED_HEADER = "525b8274c3335ea1a80c6448be2946ae78d32ea3c427a8ee06e67367653ab30e"
COMPILER = Path("/usr/bin/g++-14")
COMPILER_SHA256 = "6b3696e4dcb85e1c949c732a02befa50e3983ecf94ce7e8e58d9d503b954b79d"
REBUILD_SUFFIX = "+pamolive1~c3lab1"
# Cold production builds run multiple Debian package recipes on the same runner.
PACKAGE_BUILD_TIMEOUT = 7200
PROFILES = {
    "apt": ("3.0.4", ("apt", "libapt-pkg7.0", "libapt-pkg-dev", "apt-utils"), 1),
    "icu": ("76.1-4", ("libicu76", "libicu-dev", "icu-devtools"), 2),
    "harfbuzz": ("10.2.0-1+deb13u1", ("libharfbuzz0b", "libharfbuzz-icu0"), 1),
}
SDK_FILES = {
    "apt": (Path("/usr/include/openssl/opensslv.h"), LIB / "pkgconfig/openssl.pc"),
    "harfbuzz": (Path("/usr/include/unicode/utypes.h"), LIB / "pkgconfig/icu-uc.pc"),
}


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run(*args, **kwargs):
    return subprocess.check_output(args, text=True, timeout=600, **kwargs).strip()


def package_identity(path):
    name, version, arch = run(
        "dpkg-deb", "--show", "--showformat=${Package}\t${Version}\t${Architecture}", path,
    ).split("\t")
    if arch not in ("amd64", "all") or not name or not version:
        raise ValueError(f"Invalid Debian archive identity: {path.name}")
    return name, version, arch


def checked_outputs(component, directory):
    original, names, _ = PROFILES[component]
    version = original + REBUILD_SUFFIX
    descriptors = {}
    for extension in ("buildinfo", "changes"):
        path = directory / f"{component}_{version}_amd64.{extension}"
        fields = BytesParser().parsebytes(path.read_bytes(), headersonly=True)
        if fields["Version"] != version or "amd64" not in fields["Architecture"].split():
            raise ValueError(f"Unexpected {extension} identity: {component}")
        entries = {}
        for line in fields["Checksums-Sha256"].splitlines():
            if line.strip():
                digest, size, filename = line.split()
                if filename in entries:
                    raise ValueError(f"Duplicate checksum in {extension}: {filename}")
                entries[filename] = (digest, int(size))
        descriptors[extension] = entries
    packages = {}
    for name in names:
        path = directory / f"{name}_{version}_amd64.deb"
        digest, size = sha256(path), path.stat().st_size
        if package_identity(path) != (name, version, "amd64") or any(
            table.get(path.name) != (digest, size) for table in descriptors.values()
        ):
            raise ValueError(f"Unbound rebuilt archive: {name}")
        packages[name] = {"filename": path.name, "sha256": digest, "bytes": size}
    return packages


def install_archives(paths):
    versions = {}
    for path in paths:
        name, version, _ = package_identity(path)
        if name in versions:
            raise ValueError(f"Duplicate dependency: {name}")
        versions[name] = version
    subprocess.run([
        "apt-get", "--no-install-recommends", "--no-remove", "-y",
        "-o", "Dir::Etc::sourcelist=/dev/null", "-o", "Dir::Etc::sourceparts=-",
        "install", *paths,
    ], check=True, timeout=600)
    installed = run("dpkg-query", "-W", "-f=${Package}\t${Version}\n", *versions)
    actual = dict(line.split("\t") for line in installed.splitlines())
    if actual != versions or run("dpkg", "--audit"):
        raise ValueError("Installed dependencies differ from the build profile")


def install_corrected_header(materials, directory, *, accept_corrected=False):
    fixed_sdk, = (item for item in materials.values() if "fixed-sdk" in item.scopes)
    archive = verify_material(fixed_sdk, directory)
    allowed = {ORIGINAL_HEADER, FIXED_HEADER} if accept_corrected else {ORIGINAL_HEADER}
    if HEADER.is_symlink() or not HEADER.is_file() or sha256(HEADER) not in allowed:
        raise ValueError("Unexpected installed GCC header bytes")
    with TemporaryDirectory() as folder:
        reference = Path(folder)
        run("dpkg-deb", "-x", archive, reference)
        replacement = reference / HEADER.relative_to("/")
        if replacement.is_symlink() or sha256(replacement) != FIXED_HEADER:
            raise ValueError("Unexpected replacement GCC header bytes")
        shutil.copyfile(replacement, HEADER)
    return fixed_sdk.sha256


def prepare(args, materials):
    if os.geteuid() != 0 or run("dpkg", "--print-architecture") != "amd64":
        raise ValueError("The amd64 builder requires root for package preparation")
    os.environ.update(DEBIAN_FRONTEND="noninteractive", LC_ALL="C.UTF-8")
    paths = [
        verify_material(item, args.materials) for item in materials.values()
        if args.component in item.scopes
    ]
    sdk_archive = None
    if args.component == "apt":
        openssl.verify_packages(args.sdk, sdk=True, materials=openssl.RELEASE)
        version = openssl.RELEASE.VERSION
        paths.extend(args.sdk / f"{name}_{version}_amd64.deb" for name in (
            *openssl.RUNTIME_PACKAGES, *openssl.SDK_PACKAGES,
        ))
        sdk_archive = args.sdk / f"libssl-dev_{version}_amd64.deb"
    elif args.component == "harfbuzz":
        icu = checked_outputs("icu", args.sdk)
        paths.extend(args.sdk / row["filename"] for row in icu.values())
        sdk_archive = args.sdk / icu["libicu-dev"]["filename"]
    install_archives(paths)
    install_corrected_header(materials, args.materials)
    if sdk_archive:
        with TemporaryDirectory(dir=WORK) as folder:
            reference = Path(folder)
            run("dpkg-deb", "-x", sdk_archive, reference)
            for path in SDK_FILES[args.component]:
                if sha256(path) != sha256(reference / path.relative_to("/")):
                    raise ValueError(f"Installed SDK differs: {path.name}")
    scratch = WORK / "temporary"
    scratch.mkdir(mode=0o700)
    os.chown(scratch, BUILD_USER, BUILD_USER)
    args.output.mkdir(mode=0o755)
    os.chown(args.output, BUILD_USER, BUILD_USER)
    print(f"Verified {args.component} SDK and {len(paths)} dependencies", flush=True)


def verify_vendor_tests(component, project, log):
    if not 0 < log.stat().st_size <= 32 * 1024**2:
        raise ValueError(f"Debian build log is outside its size budget: {component}")
    with log.open(encoding="utf-8", errors="replace") as stream:
        output = stream.read()
    if "dh_auto_test" not in output:
        raise ValueError(f"Debian test phase absent: {component}")
    if component == "apt":
        (cache,) = project.glob("obj-*/CMakeCache.txt")
        cmake = cache.read_text().splitlines()
        if ("100% tests passed, 0 tests failed" not in output
                or f"OPENSSL_CRYPTO_LIBRARY:FILEPATH={LIB}/libcrypto.so" not in cmake
                or "OPENSSL_INCLUDE_DIR:PATH=/usr/include" not in cmake):
            raise ValueError("APT build or test used an unexpected OpenSSL SDK")


def build_debian_package(project, log, jobs):
    with log.open("x+b") as stream:
        try:
            subprocess.run(
                ["dpkg-buildpackage", "-B", "-us", "-uc", f"-j{jobs}"], check=True,
                stdout=stream, stderr=subprocess.STDOUT, cwd=project, timeout=PACKAGE_BUILD_TIMEOUT,
            )
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            tail_size = 8192
            end = stream.seek(0, os.SEEK_END)
            stream.seek(max(0, end - tail_size))
            tail = stream.read(tail_size).decode("utf-8", errors="replace")
            print(tail, file=sys.stderr, flush=True)
            raise


def build(args, materials):
    capabilities = Path("/proc/self/status").read_text()
    if (os.geteuid() != BUILD_USER or os.getegid() != BUILD_USER
            or "CapEff:\t0000000000000000" not in capabilities
            or "NoNewPrivs:\t1" not in capabilities):
        raise ValueError("The build needs an isolated, unprivileged user")
    if sha256(COMPILER.resolve(strict=True)) != COMPILER_SHA256 or sha256(HEADER) != FIXED_HEADER:
        raise ValueError("The reviewed compiler or header is missing")
    component = args.component
    upstream, _, jobs = PROFILES[component]
    version = upstream + REBUILD_SUFFIX
    sources = [verify_material(item, args.materials) for item in materials.values()
               if f"{component}-source" in item.scopes]
    descriptor, = (path for path in sources if path.suffix == ".dsc")
    project = WORK / component
    run("dpkg-source", "-x", descriptor, project, cwd=WORK)
    if run("dpkg-parsechangelog", "-SVersion", cwd=project) != upstream:
        raise ValueError("The unpacked Debian source version differs")
    changelog = project / "debian/changelog"
    date = (
        "Mon, 30 Nov 2026 22:41:11 +0000"
        if component == "icu" else "Tue, 01 Dec 2026 00:00:00 +0000"
    )
    description = {
        "apt": "Qualify the authenticated APT source with the reviewed GCC and OpenSSL SDKs.",
        "icu": "Build the authenticated Trixie ICU source with the reviewed GCC header.",
        "harfbuzz": "Build the authenticated HarfBuzz source with the reviewed GCC and ICU SDKs.",
    }[component]
    changelog.write_bytes((
        f"{component} ({version}) UNRELEASED; urgency=medium\n\n"
        f"  * {description}\n\n"
        f" -- PamOlive Local Qualification <qualification@example.invalid>  {date}\n\n"
    ).encode() + changelog.read_bytes())
    os.environ.update(HOME=str(WORK), LC_ALL="C" if component == "icu" else "C.UTF-8",
                      DEB_BUILD_OPTIONS=f"parallel={jobs}", TMPDIR=str(WORK / "temporary"))
    os.environ.pop("DEB_BUILD_PROFILES", None)
    if component != "icu":
        os.environ.update(
            CC="/usr/bin/gcc-14", CXX=str(COMPILER),
            DEB_CXXFLAGS_MAINT_APPEND="--param=ggc-min-expand=20 --param=ggc-min-heapsize=32768",
        )
    run("dpkg-checkbuilddeps", "-B", "-a", "amd64", cwd=project)
    log = args.output / "debian-build.log"
    print(f"Building {component} with Debian tests (timeout {PACKAGE_BUILD_TIMEOUT}s)", flush=True)
    build_debian_package(project, log, jobs)
    verify_vendor_tests(component, project, log)
    if sha256(HEADER) != FIXED_HEADER:
        raise ValueError("The GCC header changed during the build")
    packages = checked_outputs(component, WORK)
    for name in [row["filename"] for row in packages.values()] + [
        f"{component}_{version}_amd64.{extension}" for extension in ("buildinfo", "changes")
    ]:
        shutil.copyfile(WORK / name, args.output / name)
    (args.output / "build.json").write_text(json.dumps({
        "schema": "pamolive.gcc-consumer-rebuild/1", "component": component, "version": version,
        "lock_sha256": sha256(LOCK), "recipe_sha256": sha256(Path(__file__)),
        "header_sha256": sha256(HEADER), "compiler_sha256": COMPILER_SHA256,
        "build_log_sha256": sha256(log), "packages": packages,
    }, indent=2) + "\n", encoding="utf-8")
    print(f"Rebuilt and verified {len(packages)} {component} packages", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("command", choices=("prepare", "build"))
    parser.add_argument("component", choices=PROFILES)
    parser.add_argument("--materials", type=Path, default=Path("/gcc-materials"))
    parser.add_argument("--output", type=Path, default=Path("/gcc-packages"))
    parser.add_argument("--sdk", type=Path)
    args = parser.parse_args()
    if args.command == "prepare" and (args.component != "icu") != (args.sdk is not None):
        parser.error("The APT and HarfBuzz prepare stages require their SDK artifacts")
    (prepare if args.command == "prepare" else build)(args, load_materials())


if __name__ == "__main__":
    main()
