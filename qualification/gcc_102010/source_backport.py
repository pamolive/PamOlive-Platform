"""Verify the signed-Debian-source inputs and the exact GCC PBDS patch delta."""

import hashlib
import json
import re
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parent
SOURCE_VERSION = "14.2.0-19"
ARCHIVES = {
    "gcc-14_14.2.0-19.debian.tar.xz": 2_577_016,
    "gcc-14_14.2.0-19.dsc": 47_347,
    "gcc-14_14.2.0.orig.tar.gz": 94_299_633,
}
INNER = "gcc-14-14.2.0/gcc-14.2.0-dfsg.tar.xz"
HEADER = "libstdc++-v3/include/ext/pb_ds/detail/binary_heap_/erase_fn_imps.hpp"
SOURCE_HEADER = f"gcc-14.2.0/{HEADER}"
EXPECTED_OLD_HEADER = "eba1a715a0b15b2df92a9a8c8e65ae6c584c0ad6f1f74526f0c38c0927b9a0e0"
EXPECTED_FIXED_HEADER = "525b8274c3335ea1a80c6448be2946ae78d32ea3c427a8ee06e67367653ab30e"
PATCH = ROOT / "debian-pbds-erase-if.diff"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(path):
    value = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            value.update(chunk)
    return value.hexdigest()


def verified_materials(directory):
    lock = (ROOT / "debian-source.sha256").read_text(encoding="ascii").splitlines()
    require(len(lock) == len(ARCHIVES), "source_lock_count")
    hashes = {}
    for row in lock:
        match = re.fullmatch(r"([0-9a-f]{64})  (gcc-14_[A-Za-z0-9._+-]+)", row)
        require(match is not None, "source_lock_format")
        value, name = match.groups()
        require(name in ARCHIVES and name not in hashes, "source_lock_name")
        path = directory / name
        require(path.is_file() and path.stat().st_size == ARCHIVES[name], "source_size")
        require(digest(path) == value, "source_hash")
        hashes[name] = value
    require(hashes.keys() == ARCHIVES.keys(), "source_lock_set")
    dsc = (directory / f"gcc-14_{SOURCE_VERSION}.dsc").read_text(encoding="utf-8")
    require("Source: gcc-14\n" in dsc and f"Version: {SOURCE_VERSION}\n" in dsc, "source_identity")
    return hashes


def old_header_from_source(directory):
    with tarfile.open(directory / "gcc-14_14.2.0.orig.tar.gz", "r:gz") as outer:
        member = outer.getmember(INNER)
        require(member.isfile() and member.size <= 100 * 1024 * 1024, "inner_source_archive")
        with outer.extractfile(member) as inner_stream:
            with tarfile.open(fileobj=inner_stream, mode="r|xz") as inner:
                for part in inner:
                    if part.name != SOURCE_HEADER:
                        continue
                    require(part.isfile() and 0 < part.size <= 8192, "source_header_type")
                    with inner.extractfile(part) as stream:
                        return stream.read(8193)
    raise ValueError("source_header_missing")


def check_patch(directory):
    old = old_header_from_source(directory)
    require(hashlib.sha256(old).hexdigest() == EXPECTED_OLD_HEADER, "old_header_hash")
    patch = PATCH.read_bytes()
    require(patch.count(b"+      m_a_entries = new_entries;\n") == 1, "patch_assignment")
    require(b"CVE-2026-102010" in patch and b"priority_queues_erase_if.cc" in patch, "patch_test")
    with tempfile.TemporaryDirectory(prefix="pamolive-gcc-source-") as temporary:
        root = Path(temporary)
        target = root / "src" / HEADER
        target.parent.mkdir(parents=True)
        target.write_bytes(old)
        test_parent = root / "src/libstdc++-v3/testsuite/ext/pb_ds/regression"
        test_parent.mkdir(parents=True)
        subprocess.run(
            ["patch", "--batch", "--forward", "--fuzz=0", "-p1", "-i", str(PATCH)],
            cwd=root, check=True, timeout=30, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        require(digest(target) == EXPECTED_FIXED_HEADER, "fixed_header_hash")
        test = test_parent / "priority_queues_erase_if.cc"
        require(test.is_file() and b"q.erase_if(&is_odd);" in test.read_bytes(), "patch_regression_test")
    return hashlib.sha256(patch).hexdigest()


def main(directory):
    hashes = verified_materials(directory)
    patch_hash = check_patch(directory)
    print(json.dumps({
        "schema": "pamolive.gcc-102010-debian-source/1",
        "source_version": SOURCE_VERSION,
        "source_archive_sha256": hashes,
        "patch_sha256": patch_hash,
        "source_verified": True,
        "patch_applies_without_fuzz": True,
        "resulting_header_sha256": EXPECTED_FIXED_HEADER,
        "binary_packages_built": False,
        "runtime_consumers_verified": False,
        "image_scan_passed": False,
    }, sort_keys=True), flush=True)


if __name__ == "__main__":
    require(len(sys.argv) == 2, "usage: source_backport.py MATERIALS")
    main(Path(sys.argv[1]))
