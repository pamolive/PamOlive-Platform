"""Cross-check Expat diagnostic receipts without granting product authority.

The caller must separately authenticate both CI runs and artifact ZIP digests.
This module compares the supplied receipt bytes; it does not read an OCI archive.
"""

import argparse
import hashlib
import json
import os
import re
import stat
from pathlib import Path

VERSION = "2.10.0-1+pamolive5"
PACKAGE_PATHS = {
    "libexpat1": "/usr/share/pamolive/expat4/packages/runtime/",
    "libexpat1-dev": "/usr/share/pamolive/expat4/packages/sdk/",
}
HEX = re.compile(r"[0-9a-f]{64}\Z")
REVISION = re.compile(r"[0-9a-f]{40}\Z")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def strict_json(raw, limit):
    require(type(raw) is bytes and len(raw) <= limit, "receipt_size")

    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate_json_key")
            result[key] = value
        return result

    def constant(_value):
        raise ValueError("nonfinite_json")

    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                      parse_constant=constant)


def read_regular(path, limit):
    """Read a bounded stable regular file, refusing symlinks where supported."""
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_size <= limit,
            "receipt_file_type_or_size")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        opened = os.fstat(descriptor)
        require(stat.S_ISREG(opened.st_mode)
                and (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns)
                == (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns),
                "receipt_file_changed")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read(limit + 1)
        after = os.fstat(descriptor)
        current = path.lstat()
        require(len(raw) <= limit and len(raw) == before.st_size
                and (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
                == (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
                and (current.st_dev, current.st_ino, current.st_size, current.st_mtime_ns)
                == (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns),
                "receipt_file_changed")
        return raw
    finally:
        os.close(descriptor)


def check(compare_raw, image_raw, policy_raw, *, revision):
    """Return a non-authorizing consistency receipt for three supplied reports."""
    require(type(revision) is str and REVISION.fullmatch(revision),
            "expected_revision")
    compare = strict_json(compare_raw, 1024 * 1024)
    image = strict_json(image_raw, 2 * 1024 * 1024)
    policy = strict_json(policy_raw, 2 * 1024 * 1024)
    require(type(compare) is dict and
            compare.get("schema") in {
                "pamolive.expat-independent-byte-compare/1",
                "pamolive.expat-independent-byte-compare/2",
            }
            and compare.get("revision") == revision
            and compare.get("byte_equal") is True,
            "independent_comparison")
    if compare["schema"].endswith("/2"):
        require(compare.get("marked_package_payload_reverified") is True,
                "marked_package_payload_not_reverified")
    else:
        require("marked_package_payload_reverified" not in compare,
                "historical_comparison_schema")
    for field in ("source_to_binary_proved", "product_qualified",
                  "fixed4_admitted", "authorizes_exception",
                  "publication_authorized"):
        require(compare.get(field) is False, "comparison_authority")
    rows = compare.get("packages")
    require(type(rows) is list and len(rows) == len(PACKAGE_PATHS),
            "comparison_packages")
    by_name = {}
    for row in rows:
        require(type(row) is dict and set(row) == {
            "name", "version", "architecture", "bytes", "sha256"
        }, "comparison_package_schema")
        name = row["name"]
        require(type(name) is str, "comparison_package_name")
        package = name.split("_", 1)[0]
        require(package in PACKAGE_PATHS and package not in by_name
                and name == f"{package}_{VERSION}_amd64.deb"
                and row["version"] == VERSION
                and row["architecture"] == "amd64"
                and type(row["bytes"]) is int and 0 < row["bytes"] <= 32 * 1024 * 1024
                and type(row["sha256"]) is str and HEX.fullmatch(row["sha256"]),
                "comparison_package_identity")
        by_name[package] = row
    require(set(by_name) == set(PACKAGE_PATHS), "comparison_package_closure")

    require(type(image) is dict
            and image.get("schema") == "pamolive.expat-product-image/3"
            and image.get("fixed4_admitted") is False
            and image.get("product_qualified") is False,
            "image_report_authority")
    archive = image.get("archive_sha256")
    image_id = image.get("image_id")
    require(type(archive) is str and HEX.fullmatch(archive)
            and type(image_id) is str and image_id.startswith("sha256:")
            and HEX.fullmatch(image_id[7:]), "image_identity")
    embedded = image.get("embedded_packages")
    require(type(embedded) is dict and set(embedded) == set(PACKAGE_PATHS),
            "embedded_package_closure")
    for package, prefix in PACKAGE_PATHS.items():
        row = embedded[package]
        expected = by_name[package]
        require(type(row) is dict and set(row) == {"path", "bytes", "sha256"}
                and row["path"] == prefix + expected["name"]
                and type(row["bytes"]) is int
                and row["bytes"] == expected["bytes"]
                and row["sha256"] == expected["sha256"],
                "embedded_package_mismatch")
    payload = image.get("payload_binding")
    require(type(payload) is dict
            and payload.get("schema") == "pamolive.expat-deb-payload-binding/1"
            and payload.get("runtime_sha256") == by_name["libexpat1"]["sha256"]
            and payload.get("sdk_sha256") == by_name["libexpat1-dev"]["sha256"]
            and payload.get("source_to_binary_proved") is False
            and payload.get("product_qualified") is False
            and payload.get("authorizes_exception") is False,
            "payload_receipt_mismatch")

    require(type(policy) is dict
            and policy.get("schema") == "pamolive.image-scan-result.v1"
            and policy.get("config_id") == image_id,
            "scan_image_identity")
    binding = policy.get("expat_binding")
    require(type(binding) is dict and set(binding) == {
        "archive_sha256", "image_id", "report_sha256", "authorizes_exception"
    } and binding["archive_sha256"] == archive
        and binding["image_id"] == image_id
        and binding["report_sha256"] == sha256(image_raw)
        and binding["authorizes_exception"] is False,
        "scan_expat_binding")
    result = {
        "schema": ("pamolive.expat-product-receipt-consistency/2"
                   if compare["schema"].endswith("/2") else
                   "pamolive.expat-product-receipt-consistency/1"),
        "revision_claimed_by_comparison": revision,
        "comparison_report_sha256": sha256(compare_raw),
        "product_report_sha256": sha256(image_raw),
        "scan_report_sha256": sha256(policy_raw),
        "image_id": image_id,
        "archive_sha256": archive,
        "packages": [dict(by_name[name]) for name in sorted(by_name)],
        "receipt_consistency_verified": True,
        "product_revision_authenticated": False,
        "artifact_transport_authenticated": False,
        "oci_archive_reverified": False,
        "source_to_binary_proved": False,
        "product_qualified": False,
        "publication_authorized": False,
    }
    if compare["schema"].endswith("/2"):
        result["marked_package_payload_reverified"] = True
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--comparison", required=True, type=Path)
    parser.add_argument("--image-report", required=True, type=Path)
    parser.add_argument("--scan-report", required=True, type=Path)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    result = check(read_regular(args.comparison, 1024 * 1024),
                   read_regular(args.image_report, 2 * 1024 * 1024),
                   read_regular(args.scan_report, 2 * 1024 * 1024),
                   revision=args.revision)
    with args.output.open("xb") as output:
        output.write((json.dumps(result, sort_keys=True) + "\n").encode())


if __name__ == "__main__":
    main()
