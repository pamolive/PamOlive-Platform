"""Second, non-authorizing Expat byte check on the exact CI image archive.

This check does not reuse expat_image's Expat decisions. It shares the bounded
generic Docker archive reader, so it is not an independent OCI implementation
or a source-to-binary attestation. The standalone second-pass receipt attests
only this check; consumers of the optional four-body export must require its
closed directory with its own paired receipt and manifest.
"""

import argparse
import hashlib
import json
import os
import re
import stat
import tarfile
from pathlib import Path

from deploy import qualified_image as image
from deploy import qualify_image_scan as gate

SHA = re.compile(r"[0-9a-f]{64}\Z")
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}\Z")
MAX_REPORT = 2 * 1024**2

PACKAGE_PINS = {
    "libexpat1": (
        "/usr/share/pamolive/expat4/packages/runtime/libexpat1_2.10.0-1+pamolive5_amd64.deb",
        132052,
        "8a040ea32e310ca0c3b3cbb8755e537f6f9ebcbe52c6471bbd87d0bacf3d8e8b",
    ),
    "libexpat1-dev": (
        "/usr/share/pamolive/expat4/packages/sdk/libexpat1-dev_2.10.0-1+pamolive5_amd64.deb",
        190412,
        "81e7f127935e62e90a0f6fbd0c26507398f786d04fe6b75ea6d43c35feb09229",
    ),
}
ELF_PINS = {
    "libexpat.so.1": (
        "/usr/lib/x86_64-linux-gnu/libexpat.so.1",
        "/usr/lib/x86_64-linux-gnu/libexpat.so.1.13.1",
        "669271c3a324639e330e0dca2b9146c0ef9ad6bd69c848b35fc1df42ed140399",
    ),
    "libexpatw.so.1": (
        "/usr/lib/x86_64-linux-gnu/libexpatw.so.1",
        "/usr/lib/x86_64-linux-gnu/libexpatw.so.1.13.1",
        "ff1d6efba3d2e1b140d919646f5c43b11ace5bbb34aac9caffc5212032e24fbe",
    ),
    "pyexpat": (
        "/usr/local/lib/python3.12/lib-dynload/pyexpat.cpython-312-x86_64-linux-gnu.so",
        "/usr/local/lib/python3.12/lib-dynload/pyexpat.cpython-312-x86_64-linux-gnu.so",
        "4e9d0af8b9b0af4bb998f0bff493d608adebe11f534fc5d771e860cf1b2f9e92",
    ),
    "_elementtree": (
        "/usr/local/lib/python3.12/lib-dynload/_elementtree.cpython-312-x86_64-linux-gnu.so",
        "/usr/local/lib/python3.12/lib-dynload/_elementtree.cpython-312-x86_64-linux-gnu.so",
        "08986d651312fef49e9c2450193d7ceecb43b65605ce880c96051953cc0a6629",
    ),
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(row):
    # Windows can report creation/change timestamps asynchronously after a
    # just-created synthetic TAR is closed. Linux CI keeps the ctime guard.
    ctime = row.st_ctime_ns if os.name == "posix" else None
    return (row.st_dev, row.st_ino, row.st_mode, row.st_nlink,
            row.st_size, row.st_mtime_ns, ctime)


def strict_json(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_REPORT, "second_pass_report_budget")

    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "second_pass_duplicate_key")
            result[key] = value
        return result

    def constant(_value):
        raise ValueError("second_pass_nonfinite_json")

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                           parse_constant=constant)
    except (UnicodeDecodeError, RecursionError, json.JSONDecodeError) as error:
        raise ValueError("second_pass_report_json") from error
    gate.bounded(value)
    return value


def read_regular(path, maximum):
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and 0 < before.st_size <= maximum, "second_pass_regular_budget")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_BINARY", 0))
    try:
        opened = os.fstat(fd)
        require(identity(opened) == identity(before), "second_pass_file_changed")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(maximum + 1)
        after = os.fstat(fd)
        require(len(raw) == before.st_size and identity(after) == identity(before)
                and identity(path.lstat()) == identity(before),
                "second_pass_file_changed")
        return raw
    finally:
        os.close(fd)


def export_verified_bytes(facts, receipt, config_raw, qualified_raw,
                          destination, revision, run_id, attempt):
    """Retain only four public, already verified Expat bodies for later comparison."""
    require(type(revision) is str and re.fullmatch(r"[a-f0-9]{40}", revision),
            "second_pass_export_revision")
    require(type(run_id) is str and re.fullmatch(r"[1-9][0-9]{0,18}", run_id)
            and type(attempt) is str and re.fullmatch(r"[1-9][0-9]{0,5}", attempt),
            "second_pass_export_run")
    config = strict_json(config_raw)
    require(type(config) is dict and type(config.get("config")) is dict,
            "second_pass_export_config")
    image.verify_labels(config["config"].get("Labels", {}), revision)
    qualified = strict_json(qualified_raw)
    require(type(qualified) is dict and set(qualified) == {
        "schema", "source", "revision", "platform", "image_id", "archive_sha256"}
        and qualified["schema"] == "pamolive.qualified-image/1"
        and qualified["source"] == image.SOURCE
        and qualified["revision"] == revision
        and qualified["platform"] == "linux/amd64"
        and qualified["image_id"] == receipt["image_id"]
        and qualified["archive_sha256"] == receipt["archive_sha256"],
        "second_pass_export_qualified_identity")
    destination = Path(destination)
    require(destination.name == "expat-product-bytes"
            and not destination.exists() and not destination.is_symlink()
            and destination.parent.is_dir() and not destination.parent.is_symlink(),
            "second_pass_export_destination")
    staging = destination.parent.parent / "expat-product-bytes.pending"
    require(not staging.exists() and not staging.is_symlink(),
            "second_pass_export_staging")
    names = {
        "runtime.deb": (PACKAGE_PINS["libexpat1"][0],
                        receipt["packages"]["libexpat1"]["sha256"]),
        "sdk.deb": (PACKAGE_PINS["libexpat1-dev"][0],
                    receipt["packages"]["libexpat1-dev"]["sha256"]),
        "libexpat.so.1.13.1": (ELF_PINS["libexpat.so.1"][1],
                                receipt["active_elf_sha256"]["libexpat.so.1"]),
        "libexpatw.so.1.13.1": (ELF_PINS["libexpatw.so.1"][1],
                                 receipt["active_elf_sha256"]["libexpatw.so.1"]),
    }
    require(len(names) == 4 and len({path for path, _ in names.values()}) == 4,
            "second_pass_export_closure")
    staging.mkdir(mode=0o700)
    members = []
    for name, (source_path, expected_sha) in names.items():
        raw = facts.captured[source_path]
        require(0 < len(raw) <= 2 * 1024**2 and digest(raw) == expected_sha,
                "second_pass_export_bytes")
        path = staging / name
        with path.open("xb") as stream:
            stream.write(raw)
        require(read_regular(path, 2 * 1024**2) == raw,
                "second_pass_export_readback")
        members.append({"name": name, "source_path": source_path,
                        "bytes": len(raw), "sha256": expected_sha})
    receipt_raw = (json.dumps(receipt, sort_keys=True) + "\n").encode("utf-8")
    require(len(receipt_raw) <= 16 * 1024, "second_pass_export_receipt_budget")
    with (staging / "second-pass.json").open("xb") as stream:
        stream.write(receipt_raw)
    require(read_regular(staging / "second-pass.json", 16 * 1024) == receipt_raw,
            "second_pass_export_receipt_readback")
    manifest = {
        "schema": "pamolive.expat-product-byte-export/1",
        "revision": revision,
        "run_id": int(run_id),
        "run_attempt": int(attempt),
        "image_id": receipt["image_id"],
        "archive_sha256_claimed_by_ci": receipt["archive_sha256"],
        "second_pass_receipt_sha256": digest(receipt_raw),
        "members": members,
        "independent_oci_reextraction": False,
        "source_to_binary_proved": False,
        "product_qualified": False,
        "publication_authorized": False,
    }
    encoded = (json.dumps(manifest, sort_keys=True) + "\n").encode("utf-8")
    require(len(encoded) <= 16 * 1024, "second_pass_export_manifest_budget")
    with (staging / "manifest.json").open("xb") as stream:
        stream.write(encoded)
    require(read_regular(staging / "manifest.json", 16 * 1024) == encoded,
            "second_pass_export_manifest_readback")
    staging.rename(destination)


def verify(archive, expected_image_id, report_raw, *, return_facts=False):
    """Re-read six fixed Expat objects; emit DATA, never vulnerability authority."""
    require(type(expected_image_id) is str and IMAGE_ID.fullmatch(expected_image_id),
            "second_pass_image_id")
    packages, elves = PACKAGE_PINS, ELF_PINS
    require(type(packages) is dict
            and set(packages) == {"libexpat1", "libexpat1-dev"}
            and type(elves) is dict
            and set(elves) == {"libexpat.so.1", "libexpatw.so.1",
                                "pyexpat", "_elementtree"},
            "second_pass_pin_closure")
    for path, size, sha in packages.values():
        require(type(path) is str and type(size) is int and 0 < size <= 1024**2
                and type(sha) is str and SHA.fullmatch(sha), "second_pass_package_pin")
    for alias, target, sha in elves.values():
        require(type(alias) is str and type(target) is str
                and type(sha) is str and SHA.fullmatch(sha), "second_pass_elf_pin")
    report = strict_json(report_raw)
    require(type(report) is dict and report.get("schema") == "pamolive.expat-product-image/3"
            and report.get("image_id") == expected_image_id
            and report.get("product_qualified") is False
            and report.get("fixed4_admitted") is False
            and report.get("operational_GO") is False
            and report.get("source_to_binary_proved", False) is False
            and report.get("authorizes_exception", False) is False
            and report.get("publication_authorized", False) is False,
            "second_pass_report_authority")
    embedded = report.get("embedded_packages")
    active = report.get("active")
    payload = report.get("payload_binding")
    require(type(embedded) is dict and set(embedded) == set(packages)
            and type(active) is dict and set(active) == set(elves)
            and type(payload) is dict
            and payload.get("schema") == "pamolive.expat-deb-payload-binding/1"
            and payload.get("source_to_binary_proved") is False
            and payload.get("product_qualified") is False
            and payload.get("authorizes_exception") is False
            and payload.get("publication_authorized", False) is False,
            "second_pass_report_closure")

    path = Path(archive)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and 0 < before.st_size <= image.MAX_ARCHIVE_SIZE,
            "second_pass_archive_budget")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_BINARY", 0))
    try:
        with os.fdopen(fd, "rb", closefd=False) as stream:
            opened = os.fstat(fd)
            require(identity(opened) == identity(before), "second_pass_archive_changed")
            archive_sha = image.archive_hash(None, archive_stream=stream)
            require(report.get("archive_sha256") == archive_sha,
                    "second_pass_report_archive")
            stream.seek(0)
            with tarfile.open(fileobj=stream, mode="r:",
                              tarinfo=gate.BoundedTarInfo) as outer:
                manifest = gate.docker_manifest(outer, require_config=True)
                config = image.tar_metadata(outer, manifest["Config"], 2 * 1024**2)
            require("sha256:" + digest(config) == expected_image_id,
                    "second_pass_config_id")
            stream.seek(0)
            wanted = [row[0] for row in packages.values()]
            wanted.extend(row[1] for row in elves.values())
            facts = gate.archive_facts(None, [], read_paths=wanted, archive_stream=stream)
            require(set(facts.captured) == set(wanted), "second_pass_objects_missing")
            stream.seek(0)
            require(image.archive_hash(None, archive_stream=stream) == archive_sha,
                    "second_pass_archive_changed")
            require(identity(os.fstat(fd)) == identity(before)
                    and identity(path.lstat()) == identity(before),
                    "second_pass_archive_changed")
    finally:
        os.close(fd)

    result_packages = {}
    for name, (location, size, sha) in packages.items():
        raw = facts.captured[location]
        require(len(raw) == size and digest(raw) == sha,
                "second_pass_package_bytes")
        require(embedded[name] == {"path": location, "bytes": size, "sha256": sha},
                "second_pass_package_report")
        require(payload.get("runtime_sha256" if name == "libexpat1" else "sdk_sha256") == sha,
                "second_pass_payload_report")
        result_packages[name] = {"bytes": size, "sha256": sha}

    result_elves = {}
    for name, (alias, target, sha) in elves.items():
        raw = facts.captured[target]
        entry = facts.entries.get(target, {})
        row = active[name]
        require(type(row) is dict and digest(raw) == sha
                and entry.get("type") == "elf"
                and entry.get("class") == 64 and entry.get("machine") == 62
                and entry.get("sha256") == sha
                and row.get("alias") == alias and row.get("target") == target
                and row.get("sha256") == sha, "second_pass_elf_bytes")
        if alias != target:
            link = facts.entries.get(alias, {})
            require(link.get("type") == "symlink"
                    and link.get("target") == Path(target).name,
                    "second_pass_elf_alias")
        result_elves[name] = sha
    require(payload.get("libraries") == {
        name: result_elves[name] for name in ("libexpat.so.1", "libexpatw.so.1")
    } and payload.get("python_modules") == {
        name: result_elves[name] for name in ("pyexpat", "_elementtree")
    }, "second_pass_payload_elves")
    receipt = {
        "schema": "pamolive.expat-oci-second-pass/1",
        "image_id": expected_image_id,
        "archive_sha256": archive_sha,
        "first_report_sha256": digest(report_raw),
        "packages": result_packages,
        "active_elf_sha256": result_elves,
        "second_expat_check_completed": True,
        "shared_generic_oci_reader": True,
        "independent_runner_or_transport_verified": False,
        "source_to_binary_proved": False,
        "product_qualified": False,
        "authorizes_exception": False,
        "publication_authorized": False,
    }
    return (receipt, facts, config) if return_facts else receipt


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--image-id", required=True)
    parser.add_argument("--source-report", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--export-dir", type=Path)
    parser.add_argument("--revision")
    parser.add_argument("--run-id")
    parser.add_argument("--run-attempt")
    parser.add_argument("--qualified-report", type=Path)
    args = parser.parse_args(argv)
    exporting = args.export_dir is not None
    require((exporting and all(value is not None for value in (
                args.revision, args.run_id, args.run_attempt, args.qualified_report)))
            or (not exporting and all(value is None for value in (
                args.revision, args.run_id, args.run_attempt, args.qualified_report))),
            "second_pass_export_cli")
    verified = verify(args.archive, args.image_id,
                      read_regular(args.source_report, MAX_REPORT),
                      return_facts=exporting)
    receipt = verified[0] if exporting else verified
    with args.output.open("xb") as stream:
        stream.write((json.dumps(receipt, sort_keys=True) + "\n").encode("utf-8"))
    if exporting:
        export_verified_bytes(
            verified[1], receipt, verified[2],
            read_regular(args.qualified_report, MAX_REPORT),
            args.export_dir, args.revision, args.run_id, args.run_attempt,
        )


if __name__ == "__main__":
    main()
