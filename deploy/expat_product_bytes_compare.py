"""Compare four exported product Expat bodies to a clean R3 Debian rebuild.

This verifies the exported bytes, not independent inclusion in the OCI archive
or a complete source-to-binary attestation. It never grants vulnerability or
publication authority.
"""

import argparse
import hashlib
import io
import json
import re
import tarfile
from pathlib import Path

from deploy import expat_deb_payload as deb
from deploy import expat_oci_second_pass as second
from deploy import qualify_image_scan as gate

MAX_TAR = 1024**2
MAX_MEMBER = 2 * 1024**2
NAMES = ("runtime.deb", "sdk.deb", "libexpat.so.1.13.1",
         "libexpatw.so.1.13.1")
PACKAGE_NAMES = (
    "libexpat1_2.10.0-1+pamolive5_amd64.deb",
    "libexpat1-dev_2.10.0-1+pamolive5_amd64.deb",
)


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def clean_packages(path):
    """Read only the two canonical R3 USTAR members, never extract paths."""
    raw = second.read_regular(Path(path), MAX_TAR)
    found = {}
    position = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:",
                          tarinfo=gate.BoundedTarInfo) as archive:
            for entry in archive:
                need(len(found) < 2 and entry.name == PACKAGE_NAMES[len(found)]
                     and entry.isfile() and not entry.pax_headers
                     and entry.mode == 0o644 and entry.uid == 0
                     and entry.gid == 0 and entry.mtime == 0
                     and entry.offset == position
                     and entry.offset_data == position + 512
                     and raw[position + 257:position + 265]
                     in (b"ustar  \x00", b"ustar\x0000")
                     and 0 < entry.size <= MAX_MEMBER,
                     "product_bytes_r3_tar_member")
                body = archive.extractfile(entry).read(MAX_MEMBER + 1)
                need(len(body) == entry.size, "product_bytes_r3_tar_body")
                end = entry.offset_data + entry.size
                position = (end + 511) & ~511
                need(position <= len(raw) and not any(raw[end:position]),
                     "product_bytes_r3_tar_padding")
                found[entry.name] = body
    except tarfile.TarError as error:
        raise ValueError("product_bytes_r3_tar_invalid") from error
    need(tuple(found) == PACKAGE_NAMES and len(raw) - position >= 1024
         and not any(raw[position:]), "product_bytes_r3_tar_closure")
    return found, sha(raw)


def compare(product_dir, r3_packages_tar, r3_compare_json):
    root = Path(product_dir)
    need(root.is_dir() and not root.is_symlink(), "product_bytes_directory")
    need({entry.name for entry in root.iterdir()}
         == set(NAMES) | {"manifest.json", "second-pass.json"},
         "product_bytes_namespace")
    manifest = second.strict_json(second.read_regular(root / "manifest.json", 16 * 1024))
    need(type(manifest) is dict
         and set(manifest) == {"schema", "revision", "run_id", "run_attempt",
                               "image_id", "archive_sha256_claimed_by_ci",
                               "second_pass_receipt_sha256", "members",
                               "independent_oci_reextraction",
                               "source_to_binary_proved", "product_qualified",
                               "publication_authorized"}
         and manifest["schema"] == "pamolive.expat-product-byte-export/1"
         and type(manifest["revision"]) is str
         and re.fullmatch(r"[a-f0-9]{40}", manifest["revision"])
         and type(manifest["run_id"]) is int and manifest["run_id"] > 0
         and type(manifest["run_attempt"]) is int and manifest["run_attempt"] > 0
         and type(manifest["image_id"]) is str
         and second.IMAGE_ID.fullmatch(manifest["image_id"])
         and type(manifest["archive_sha256_claimed_by_ci"]) is str
         and second.SHA.fullmatch(manifest["archive_sha256_claimed_by_ci"])
         and type(manifest["second_pass_receipt_sha256"]) is str
         and second.SHA.fullmatch(manifest["second_pass_receipt_sha256"])
         and all(manifest[key] is False for key in (
             "independent_oci_reextraction", "source_to_binary_proved",
             "product_qualified", "publication_authorized")),
         "product_bytes_manifest_identity")
    receipt_raw = second.read_regular(root / "second-pass.json", 16 * 1024)
    receipt = second.strict_json(receipt_raw)
    need(sha(receipt_raw) == manifest["second_pass_receipt_sha256"]
         and type(receipt) is dict
         and receipt.get("schema") == "pamolive.expat-oci-second-pass/1"
         and receipt.get("image_id") == manifest["image_id"]
         and receipt.get("archive_sha256")
         == manifest["archive_sha256_claimed_by_ci"]
         and receipt.get("second_expat_check_completed") is True
         and receipt.get("source_to_binary_proved") is False
         and receipt.get("product_qualified") is False
         and receipt.get("publication_authorized") is False,
         "product_bytes_paired_receipt")
    paths = (second.PACKAGE_PINS["libexpat1"][0],
             second.PACKAGE_PINS["libexpat1-dev"][0],
             second.ELF_PINS["libexpat.so.1"][1],
             second.ELF_PINS["libexpatw.so.1"][1])
    rows = manifest["members"]
    need(type(rows) is list and len(rows) == 4,
         "product_bytes_manifest_members")
    bodies = {}
    for row, name, source_path in zip(rows, NAMES, paths, strict=True):
        need(type(row) is dict and set(row) == {
            "name", "source_path", "bytes", "sha256"}
            and row["name"] == name and row["source_path"] == source_path
            and type(row["bytes"]) is int and 0 < row["bytes"] <= MAX_MEMBER
            and type(row["sha256"]) is str and second.SHA.fullmatch(row["sha256"]),
            "product_bytes_manifest_member")
        body = second.read_regular(root / name, MAX_MEMBER)
        need(len(body) == row["bytes"] and sha(body) == row["sha256"],
             "product_bytes_export_hash")
        bodies[name] = body
    expected = (second.PACKAGE_PINS["libexpat1"][2],
                second.PACKAGE_PINS["libexpat1-dev"][2],
                second.ELF_PINS["libexpat.so.1"][2],
                second.ELF_PINS["libexpatw.so.1"][2])
    need(all(row["sha256"] == pin for row, pin in zip(rows, expected, strict=True)),
         "product_bytes_reviewed_pins")
    need(receipt.get("packages") == {
        "libexpat1": {"bytes": rows[0]["bytes"], "sha256": rows[0]["sha256"]},
        "libexpat1-dev": {"bytes": rows[1]["bytes"], "sha256": rows[1]["sha256"]},
    } and receipt.get("active_elf_sha256", {}).get("libexpat.so.1")
         == rows[2]["sha256"]
         and receipt.get("active_elf_sha256", {}).get("libexpatw.so.1")
         == rows[3]["sha256"], "product_bytes_receipt_bodies")

    packages, tar_sha = clean_packages(r3_packages_tar)
    need(bodies["runtime.deb"] == packages[PACKAGE_NAMES[0]]
         and bodies["sdk.deb"] == packages[PACKAGE_NAMES[1]],
         "product_bytes_debian_pair")
    runtime = deb.package(packages[PACKAGE_NAMES[0]], "libexpat1")
    deb.package(packages[PACKAGE_NAMES[1]], "libexpat1-dev")
    for name in NAMES[2:]:
        packaged = runtime.get(deb.LIB_DIR + name, {})
        need(packaged.get("type") == "file" and packaged.get("body") == bodies[name],
             "product_bytes_elf_payload")

    comparison = second.strict_json(
        second.read_regular(Path(r3_compare_json), 16 * 1024))
    need(type(comparison) is dict
         and comparison.get("schema") == "pamolive.expat-independent-byte-compare/2"
         and comparison.get("revision") == manifest["revision"]
         and comparison.get("byte_equal") is True
         and comparison.get("marked_package_payload_reverified") is True
         and type(comparison.get("run_id")) is int
         and comparison["run_id"] > 0
         and type(comparison.get("run_attempt")) is int
         and comparison["run_attempt"] > 0
         and comparison.get("fixed4_admitted") is False
         and comparison.get("authorizes_exception") is False
         and comparison.get("source_to_binary_proved") is False
         and comparison.get("product_qualified") is False
         and comparison.get("publication_authorized") is False
         and comparison.get("package_archive_sha256") == [tar_sha, tar_sha]
         and type(comparison.get("packages")) is list
         and len(comparison["packages"]) == 2,
         "product_bytes_r3_comparison")
    for row, name in zip(comparison["packages"], PACKAGE_NAMES, strict=True):
        need(type(row) is dict and row.get("name") == name
             and row.get("sha256") == sha(packages[name])
             and row.get("bytes") == len(packages[name]),
             "product_bytes_r3_package_pin")
    return {
        "schema": "pamolive.expat-product-byte-comparison/1",
        "revision": manifest["revision"],
        "product_run_id_claimed_by_export": manifest["run_id"],
        "product_run_attempt_claimed_by_export": manifest["run_attempt"],
        "image_id_claimed_by_export": manifest["image_id"],
        "archive_sha256_claimed_by_ci": manifest["archive_sha256_claimed_by_ci"],
        "r3_run_id_claimed_by_comparison": comparison["run_id"],
        "r3_run_attempt_claimed_by_comparison": comparison["run_attempt"],
        "r3_packages_sha256": tar_sha,
        "matched_bodies": list(NAMES),
        "exported_bytes_equal_to_r3": True,
        "github_artifact_identity_verified": False,
        "independent_oci_reextraction": False,
        "source_to_binary_proved": False,
        "product_qualified": False,
        "publication_authorized": False,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--product-export", required=True, type=Path)
    parser.add_argument("--r3-packages", required=True, type=Path)
    parser.add_argument("--r3-comparison", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    result = compare(args.product_export, args.r3_packages, args.r3_comparison)
    with args.output.open("xb") as stream:
        stream.write((json.dumps(result, sort_keys=True) + "\n").encode("utf-8"))


if __name__ == "__main__":
    main()
