"""Check a disposable Trixie installation of the GCC candidate package set."""

from __future__ import annotations

import hashlib
import json
from email.parser import Parser
from pathlib import Path

VERSION = "14.2.0-19+pamolive1"
PACKAGES = frozenset(
    {
        "cpp-14",
        "cpp-14-x86-64-linux-gnu",
        "g++-14",
        "g++-14-x86-64-linux-gnu",
        "gcc-14",
        "gcc-14-base",
        "gcc-14-test-results",
        "gcc-14-x86-64-linux-gnu",
        "libasan8",
        "libatomic1",
        "libcc1-0",
        "libgcc-14-dev",
        "libgcc-s1",
        "libgomp1",
        "libhwasan0",
        "libitm1",
        "liblsan0",
        "libquadmath0",
        "libstdc++-14-dev",
        "libstdc++6",
        "libtsan2",
        "libubsan1",
    }
)


def require(value: bool, reason: str) -> None:
    if not value:
        raise ValueError(reason)


def inspect_status(raw: bytes) -> dict:
    require(0 < len(raw) <= 32 * 1024 * 1024, "status_size")
    text = raw.decode("utf-8")
    packages = {}
    for paragraph in text.split("\n\n"):
        if not paragraph.strip():
            continue
        data = Parser().parsestr(paragraph + "\n")
        require(not data.defects and not data.is_multipart(), "status_format")
        for field in ("Package", "Version", "Architecture", "Status"):
            require(len(data.get_all(field, [])) == 1, f"status_field:{field}")
        name = data["Package"]
        require(name not in packages, "duplicate_package")
        source = data.get("Source", name).split(" ", 1)[0]
        packages[name] = {
            "version": data["Version"],
            "architecture": data["Architecture"],
            "status": data["Status"],
            "source": source,
        }
    require(PACKAGES.issubset(packages), "missing_candidate_package")
    for name in PACKAGES:
        value = packages[name]
        require(
            value["version"] == VERSION
            and value["architecture"] == "amd64"
            and value["status"] == "install ok installed"
            and value["source"] == "gcc-14",
            f"candidate_identity:{name}",
        )
    for name, value in packages.items():
        if value["source"] == "gcc-14":
            require(value["version"] == VERSION, f"mixed_gcc_source:{name}")
            require(value["status"] == "install ok installed", f"gcc_package_status:{name}")
    return {
        "schema": "pamolive.gcc14-isolated-apt-closure/1",
        "version": VERSION,
        "candidate_packages": sorted(PACKAGES),
        "all_installed": dict(sorted(packages.items())),
        "dpkg_status_sha256": hashlib.sha256(raw).hexdigest(),
        "installed_package_set_verified": True,
        "installable_closure_verified": False,
        "abi_qualified": False,
        "consumers_qualified": False,
        "image_scan_passed": False,
        "release_authority": False,
    }


def main() -> None:
    raw = Path("/var/lib/dpkg/status").read_bytes()
    report = inspect_status(raw)
    output = Path("/opt/pamolive-gcc-closure/installed.json")
    output.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
