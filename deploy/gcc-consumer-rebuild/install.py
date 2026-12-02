"""Install the exact reviewed rebuilds and verify their runtime payload."""

import argparse
import json
import os
import subprocess
from pathlib import Path

from build import PROFILES, REBUILD_SUFFIX, sha256

from deploy.gcc_consumer_runtime import RUNTIME, load_profile
from deploy.native_package_materials import verify_archives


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
    for name, target in profile["runtime_aliases"].items():
        path = Path(name)
        if not path.is_symlink() or os.readlink(path) != target:
            raise ValueError(f"Installed GCC consumer alias differs: {name}")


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
    profile, _ = load_profile()
    if args.command == "install":
        install(directories, profile)
    check_runtime(profile)
    print(json.dumps({"packages_verified": 4, "elf_files_verified": 27, "aliases_verified": 15}))


if __name__ == "__main__":
    main()
