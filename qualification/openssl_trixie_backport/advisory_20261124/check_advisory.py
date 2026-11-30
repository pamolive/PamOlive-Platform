"""Record the complete advisory candidate using the historical ABI/TLS check."""

import json
from pathlib import Path
import sys


sys.path.insert(0, str(Path(__file__).resolve().parent))
import check  # noqa: E402


INPUTS = Path("/opt/openssl-inputs")
VERSION = check.BASELINE + "+pamolive4"
RUNTIME_FILES = (
    check.LIB / "libcrypto.so.3",
    check.LIB / "libssl.so.3",
    Path("/usr/bin/openssl"),
    check.LIB / "ossl-modules/legacy.so",
)


def candidate():
    stock = json.loads((check.EVIDENCE / "stock.json").read_bytes())
    result = check.capture(VERSION)
    for library in check.LIBRARIES:
        before, after = stock[library], result[library]
        if before["symbols"] != after["symbols"] or before["sha256"] == after["sha256"]:
            raise ValueError("Unexpected ABI or library digest")

    packages = {}
    for package in check.PACKAGES:
        archive = check.EVIDENCE / (package + ".deb")
        packages[package] = {"bytes": archive.stat().st_size, "sha256": check.sha(archive)}

    check.record("candidate.json", result)
    check.record("qualification.json", {
        "schema": "pamolive.openssl-trixie-advisory-qualification/1",
        "baseline": check.BASELINE,
        "candidate": VERSION,
        "exports_preserved": True,
        "native_sdk_and_tls13_verified": True,
        "source_plan_sha256": check.sha(INPUTS / "source-plan.json"),
        "packages": packages,
        "installed_elf_sha256": {str(path): check.sha(path) for path in RUNTIME_FILES},
        "buildinfo_sha256": check.sha(check.EVIDENCE / "buildinfo"),
        "test_summary_sha256": check.sha(check.EVIDENCE / "test-summary.txt"),
    })


if __name__ == "__main__":
    if sys.argv[1:] == ["stock"]:
        check.record("stock.json", check.capture(check.BASELINE))
    elif sys.argv[1:] == ["candidate"]:
        candidate()
    else:
        raise SystemExit("Unexpected qualification mode")
