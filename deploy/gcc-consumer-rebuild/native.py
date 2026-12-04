"""Build the native remote-access components with the verified GCC SDK."""

import argparse
import json
import os
import subprocess
from pathlib import Path

from build import HEADER, install_corrected_header, run, sha256
from materials import load_materials

from deploy.gcc_consumer_runtime import (
    NATIVE_PREFIXES,
    NATIVE_RECEIPTS,
    NATIVE_SDK_ARCHIVE,
    NATIVE_SDK_FRONTEND,
    NATIVE_SDK_HEADER,
    NATIVE_SDK_TOOLS,
    NATIVE_SDK_VERSION,
    native_sdk_identity,
)

CC = "/usr/bin/gcc-14"
CXX = "/usr/bin/g++-14"
SCRIPTS = {"freerdp": Path("/build-freerdp.sh"), "guacd": Path("/build-guacd.sh")}


def verify_sdk():
    versions = run(
        "dpkg-query", "-W", "-f=${Version}\n", "gcc-14-x86-64-linux-gnu",
        "g++-14-x86-64-linux-gnu", "libstdc++-14-dev:amd64",
    ).splitlines()
    if versions != [NATIVE_SDK_VERSION] * 3 or any(
        sha256(Path(path).resolve(strict=True)) != digest
        for path, digest in NATIVE_SDK_TOOLS.items()
    ):
        raise ValueError("The native build did not select the reviewed GCC toolchain")
    drivers = (CC, CXX)
    if any(run(driver, "-dumpmachine") != "x86_64-linux-gnu"
           or run(driver, "-dumpfullversion") != "14.2.0" for driver in drivers):
        raise ValueError("Unexpected GCC target or version")
    frontend = Path(run(CXX, "-print-prog-name=cc1plus")).resolve(strict=True)
    if (str(frontend) != NATIVE_SDK_FRONTEND or HEADER.is_symlink()
            or sha256(HEADER) != NATIVE_SDK_HEADER):
        raise ValueError("Unexpected active C++ frontend or SDK header")
    dependencies = run(
        CXX, "-M", "-x", "c++", "-", input="#include <ext/pb_ds/priority_queue.hpp>\n",
    )
    if str(HEADER) not in dependencies.replace("\\\n", "").split():
        raise ValueError("The compiler did not resolve the reviewed GCC header")


def installed_elf(prefix):
    result = {}
    for path in sorted(prefix.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        with path.open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                continue
        result[path.as_posix()] = sha256(path)
    if not result:
        raise ValueError("No ELF payload was installed by the native build")
    return result


def build(component, materials):
    archive_sha256 = install_corrected_header(load_materials(), materials, accept_corrected=True)
    if archive_sha256 != NATIVE_SDK_ARCHIVE:
        raise ValueError("Unexpected GCC SDK archive")
    verify_sdk()
    script = SCRIPTS[component]
    script_sha256 = sha256(script)
    subprocess.run(["sh", script], check=True, env=os.environ | {"CC": CC, "CXX": CXX})
    verify_sdk()
    if sha256(script) != script_sha256:
        raise ValueError("The native build script changed during compilation")
    receipt = native_sdk_identity(component) | {
        "build_script_sha256": script_sha256,
        "installed_elf_sha256": installed_elf(Path(NATIVE_PREFIXES[component])),
    }
    with Path(NATIVE_RECEIPTS[component]).open("x", encoding="utf-8") as report:
        report.write(json.dumps(receipt, sort_keys=True) + "\n")
    Path(NATIVE_RECEIPTS[component]).chmod(0o444)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("component", choices=SCRIPTS)
    parser.add_argument("--materials", type=Path, default=Path("/gcc-materials"))
    args = parser.parse_args()
    build(args.component, args.materials)


if __name__ == "__main__":
    main()
