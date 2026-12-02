"""Install the exact reviewed rebuilds and verify their runtime payload."""

import argparse
import hashlib
import json
import subprocess
from pathlib import Path

from build import PROFILES, REBUILD_SUFFIX, sha256

from deploy.native_package_materials import verify_archives

PROFILE = Path(__file__).with_name("qualification.json")
PROFILE_SHA256 = "d870415ffefaf8da651ea29decb525bcedaa25e9c4e91e47811137b35b7d7c37"
RUNTIME = {"apt": ("apt", "libapt-pkg7.0"), "icu": ("libicu76",), "harfbuzz": ("libharfbuzz0b",)}


def load_profile():
    raw = PROFILE.read_bytes()
    if hashlib.sha256(raw).hexdigest() != PROFILE_SHA256:
        raise ValueError("The GCC consumer qualification changed")
    profile = json.loads(raw)
    if profile["schema"] != "pamolive.gcc-consumer-runtime/1" or (
        {name: set(packages) for name, packages in profile["packages"].items()}
        != {name: set(packages) for name, packages in RUNTIME.items()}
    ) or len(profile["installed_elf_sha256"]) != 27:
        raise ValueError("Invalid GCC consumer qualification")
    return profile


def check_runtime(profile):
    expected = {
        package: PROFILES[component][0] + REBUILD_SUFFIX
        for component, packages in RUNTIME.items() for package in packages
    }
    installed = subprocess.check_output(
        ["dpkg-query", "-W", "-f=${Package}\t${Version}\t${db:Status-Abbrev}\n", *expected],
        text=True, timeout=30,
    )
    actual = {}
    for line in installed.splitlines():
        package, version, status = line.split("\t")
        if status != "ii " or package in actual:
            raise ValueError(f"Invalid installed package state: {package}")
        actual[package] = version
    if actual != expected:
        raise ValueError("The installed GCC consumer versions differ")
    for target, digest in profile["installed_elf_sha256"].items():
        path = Path(target)
        if path.is_symlink() or not path.is_file() or sha256(path) != digest:
            raise ValueError(f"Installed GCC consumer differs: {target}")


def install(directories, profile):
    paths = []
    for component, names in RUNTIME.items():
        version = PROFILES[component][0] + REBUILD_SUFFIX
        directory = directories[component]
        packages = profile["packages"][component]
        verify_archives(directory, version, names, packages, scope=component)
        paths.extend(directory / f"{name}_{version}_amd64.deb" for name in names)
    subprocess.run(["dpkg", "--install", *paths], check=True, timeout=300)
    if subprocess.check_output(["dpkg", "--audit"], timeout=30).strip():
        raise ValueError("Incomplete runtime package transaction")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("command", choices=("install", "verify"))
    for component in RUNTIME:
        parser.add_argument(f"--{component}", type=Path)
    args = parser.parse_args()
    directories = {name: getattr(args, name) for name in RUNTIME}
    if args.command == "install" and not all(directories.values()):
        parser.error("The installer needs the APT, ICU and HarfBuzz package directories")
    profile = load_profile()
    if args.command == "install":
        install(directories, profile)
    check_runtime(profile)
    print(json.dumps({"packages_verified": 4, "elf_files_verified": 27}))


if __name__ == "__main__":
    main()
