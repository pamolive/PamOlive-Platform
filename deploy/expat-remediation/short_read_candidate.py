"""Pinned CVE-2026-139881 source delta and an isolated before/after oracle.

This module does not admit a CVE, qualify an image, or authorize publication.
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_audit
from common import HERE, check_materials, material, need, read, record, sha

SCHEMA = "pamolive.expat-short-read-backport/1"
LOCAL_VERSION = "2.10.0-1+pamolive5"
PATCH_NAME = "CVE-2026-139881.patch"
PATCH_SHA256 = "6c07f77157f69a434d3c80aefb5260343caa9627cd5f9dfd2087124b0b200618"
DEBIAN_TAR_SHA256 = "b3644a12f62d7762b62c444f69d169ba0234f13138d0240244bca64cbe35286f"
SOURCE_NAME = "expat/lib/random_dev_urandom.c"
SOURCE_PRE_SHA256 = "4d2a204c94285b0c459397619acfca5a8f5d690fbd8f419ac45879074e6afebd"
SOURCE_POST_SHA256 = "09c5165725280b1e286527701a16406e493855406f41e957b201c5c906564500"
HEADER_SHA256 = "65a0bf3666927824029dd52dc4b6af3218719999ab9f45db8d8406645960f5ab"
UPSTREAM_PR = 1542
UPSTREAM_MERGE = "506dc1424afcfea4837f3b402aa9de0ce44e08b4"


def pinned_input(materials):
    check_materials(materials)
    archive = material(materials, "expat_2.10.0.orig.tar.gz")
    need(sha(archive) == DEBIAN_TAR_SHA256, "short_read_debian_tar")
    source = source_audit.member(
        archive, "libexpat-R_2_10_0/" + SOURCE_NAME
    )
    need(sha(source) == SOURCE_PRE_SHA256, "short_read_source_preimage")
    return source


def transform(source):
    need(type(source) is bytes and sha(source) == SOURCE_PRE_SHA256,
         "short_read_source_preimage")
    patch = read(HERE / PATCH_NAME, 16384)
    result = source_audit.transform_pinned_sequence(
        {SOURCE_NAME: source}, {PATCH_NAME: patch}, ({
            "name": PATCH_NAME,
            "sha256": PATCH_SHA256,
            "files": {SOURCE_NAME: {
                "pre_sha256": SOURCE_PRE_SHA256,
                "post_sha256": SOURCE_POST_SHA256,
            }},
        },),
    )
    return result[SOURCE_NAME]


def proof():
    return {
        "schema": SCHEMA,
        "local_package_version": LOCAL_VERSION,
        "upstream_pr": UPSTREAM_PR,
        "upstream_merge_commit": UPSTREAM_MERGE,
        "local_patch_sha256": PATCH_SHA256,
        "pre_sha256": SOURCE_PRE_SHA256,
        "post_sha256": SOURCE_POST_SHA256,
        "source_only_receipt": True,
        "upstream_signature_covers_local_rebase": False,
        "binary_built": False,
        "advisory_admitted": False,
        "product_qualified": False,
    }


def apply_backport(root, receipt, *, debian):
    target = Path(root) / (SOURCE_NAME if debian else SOURCE_NAME.removeprefix("expat/"))
    before = read(target, 1024 * 1024)
    after = transform(before)
    need(read(target, 1024 * 1024) == before, "short_read_source_changed")
    need(target.write_bytes(after) == len(after), "short_read_source_write")
    need(read(target, 1024 * 1024) == after, "short_read_source_readback")
    value = proof()
    record(receipt, value)
    return value


def prepare(source_tar, before_dir, after_dir):
    raw = read(source_tar, 9 * 1024 * 1024)
    need(sha(raw) == DEBIAN_TAR_SHA256, "short_read_debian_tar")
    prefix = "libexpat-R_2_10_0/expat/lib/"
    source = source_audit.member(raw, prefix + "random_dev_urandom.c")
    header = source_audit.member(raw, prefix + "random_dev_urandom.h")
    need(sha(header) == HEADER_SHA256, "short_read_header")
    patched = transform(source)
    for folder, body in ((Path(before_dir), source), (Path(after_dir), patched)):
        need(not folder.exists(), "short_read_oracle_destination_exists")
        folder.mkdir(mode=0o700)
        for name, value in (("random_dev_urandom.c", body),
                            ("random_dev_urandom.h", header)):
            path = folder / name
            with path.open("xb") as stream:
                need(stream.write(value) == len(value), "short_read_oracle_write")
            need(read(path, 1024 * 1024) == value, "short_read_oracle_readback")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--debian-tar", required=True)
    parser.add_argument("--before-dir", required=True)
    parser.add_argument("--after-dir", required=True)
    args = parser.parse_args(argv)
    prepare(args.debian_tar, args.before_dir, args.after_dir)


if __name__ == "__main__":
    main()
