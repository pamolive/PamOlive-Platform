"""Cross-check Expat bytes copied from a stopped instance of the exact image.

The Docker Engine provides a second extraction path from the loaded image. This
is a same-runner observation, not an independent OCI parser, build attestation,
vulnerability disposition, or permission to publish the image.
"""

import argparse
import hashlib
import json
import os
import re
import stat
from pathlib import Path


IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")
MAX_REPORT = 2 * 1024**2
MAX_FILE = 32 * 1024**2
OBJECTS = {
    "runtime.deb": ("package", "libexpat1",
                    "/usr/share/pamolive/expat4/packages/runtime/libexpat1_2.10.0-1+pamolive5_amd64.deb"),
    "sdk.deb": ("package", "libexpat1-dev",
                "/usr/share/pamolive/expat4/packages/sdk/libexpat1-dev_2.10.0-1+pamolive5_amd64.deb"),
    "libexpat.so": ("elf", "libexpat.so.1",
                    "/usr/lib/x86_64-linux-gnu/libexpat.so.1.13.1"),
    "libexpatw.so": ("elf", "libexpatw.so.1",
                     "/usr/lib/x86_64-linux-gnu/libexpatw.so.1.13.1"),
    "pyexpat.so": ("elf", "pyexpat",
                   "/usr/local/lib/python3.12/lib-dynload/pyexpat.cpython-312-x86_64-linux-gnu.so"),
    "_elementtree.so": ("elf", "_elementtree",
                        "/usr/local/lib/python3.12/lib-dynload/_elementtree.cpython-312-x86_64-linux-gnu.so"),
}
FALSE_AUTHORITY = frozenset({
    "source_to_binary_proved", "product_qualified", "fixed4_admitted",
    "new_advisories_admitted", "advisories_admitted", "advisory_admitted",
    "authorizes_exception", "publication_authorized", "operational_GO",
    "base_origin_attested", "native_report_metadata_attested",
    "cryptographic_build_attestation_verified", "build_verified",
    "local_build_attestation", "independent_runner_or_transport_verified",
    "reproducible_under_recorded_tcb",
})


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(row):
    return (row.st_dev, row.st_ino, row.st_mode, row.st_nlink, row.st_size,
            row.st_mtime_ns, row.st_ctime_ns if os.name == "posix" else None)


def read_regular(path, maximum):
    path = Path(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and 0 < before.st_size <= maximum, "engine_file_budget")
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                         | getattr(os, "O_BINARY", 0))
    try:
        require(identity(os.fstat(descriptor)) == identity(before),
                "engine_file_changed")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read(maximum + 1)
        require(len(raw) == before.st_size
                and identity(os.fstat(descriptor)) == identity(before)
                and identity(path.lstat()) == identity(before),
                "engine_file_changed")
        return raw
    finally:
        os.close(descriptor)


def strict_json(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_REPORT,
            "engine_report_budget")

    def pairs(items):
        value = {}
        for key, item in items:
            require(key not in value, "engine_duplicate_key")
            value[key] = item
        return value

    def constant(_value):
        raise ValueError("engine_nonfinite_json")

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                          parse_constant=constant)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError("engine_report_json") from error


def reject_promotion_flags(value):
    """An observed byte match must not launder a nested admission claim."""
    pending = [value]
    while pending:
        item = pending.pop()
        if type(item) is dict:
            for key, child in item.items():
                if key in FALSE_AUTHORITY:
                    require(child is False, "engine_forged_authority")
                elif type(child) in (dict, list):
                    pending.append(child)
        elif type(item) is list:
            pending.extend(item)


def verify(directory, first_raw, second_raw, image_id):
    """Require both OCI reports and independently hash six Engine copies."""
    require(type(image_id) is str and IMAGE_ID.fullmatch(image_id),
            "engine_image_id")
    first, second = strict_json(first_raw), strict_json(second_raw)
    reject_promotion_flags(first)
    reject_promotion_flags(second)
    require(type(first) is dict and first.get("schema") == "pamolive.expat-product-image/3"
            and first.get("image_id") == image_id
            and first.get("product_qualified") is False
            and first.get("fixed4_admitted") is False
            and first.get("operational_GO") is False
            and first.get("native_report_metadata_attested") is False
            and first.get("source_to_binary_proved", False) is False
            and first.get("authorizes_exception", False) is False
            and first.get("publication_authorized", False) is False,
            "engine_first_report")
    payload, snapshot, runtime = (first.get("payload_binding"),
                                  first.get("snapshot"), first.get("runtime"))
    require(type(payload) is dict
            and payload.get("schema") == "pamolive.expat-deb-payload-binding/1"
            and payload.get("source_to_binary_proved") is False
            and payload.get("product_qualified") is False
            and payload.get("authorizes_exception") is False
            and payload.get("publication_authorized", False) is False
            and type(snapshot) is dict
            and snapshot.get("base_origin_attested") is False
            and type(runtime) is dict
            and runtime.get("fixed4_admitted") is False,
            "engine_nested_authority")
    require(type(second) is dict and second.get("schema") == "pamolive.expat-oci-second-pass/1"
            and second.get("image_id") == image_id
            and second.get("first_report_sha256") == digest(first_raw)
            and second.get("archive_sha256") == first.get("archive_sha256")
            and second.get("second_expat_check_completed") is True
            and second.get("shared_generic_oci_reader") is True
            and second.get("independent_runner_or_transport_verified") is False
            and second.get("source_to_binary_proved") is False
            and second.get("product_qualified") is False
            and second.get("authorizes_exception") is False
            and second.get("publication_authorized") is False,
            "engine_second_report")
    archive_sha = second["archive_sha256"]
    require(type(archive_sha) is str and SHA.fullmatch(archive_sha),
            "engine_archive_sha")
    packages, active = first.get("embedded_packages"), first.get("active")
    second_packages = second.get("packages")
    second_elves = second.get("active_elf_sha256")
    require(type(packages) is dict and type(active) is dict
            and type(second_packages) is dict and type(second_elves) is dict
            and set(packages) == set(second_packages) == {"libexpat1", "libexpat1-dev"}
            and set(active) == set(second_elves)
            == {"libexpat.so.1", "libexpatw.so.1", "pyexpat", "_elementtree"},
            "engine_object_closure")
    directory = Path(directory)
    require(directory.is_dir() and not directory.is_symlink()
            and {entry.name for entry in directory.iterdir()} == set(OBJECTS),
            "engine_copy_closure")
    observed = {}
    for filename, (kind, name, path) in OBJECTS.items():
        if kind == "package":
            row = packages[name]
            second_row = second_packages[name]
            require(type(row) is dict and type(second_row) is dict
                    and row.get("path") == path
                    and type(row.get("bytes")) is int
                    and 0 < row["bytes"] <= MAX_FILE
                    and row.get("sha256") == second_row.get("sha256")
                    and row.get("bytes") == second_row.get("bytes"),
                    "engine_package_report")
            expected_size = row["bytes"]
            expected_sha = row["sha256"]
        else:
            row = active[name]
            require(type(row) is dict and row.get("target") == path
                    and row.get("sha256") == second_elves[name],
                    "engine_elf_report")
            expected_size = None
            expected_sha = row["sha256"]
        require(type(expected_sha) is str and SHA.fullmatch(expected_sha),
                "engine_object_sha")
        raw = read_regular(directory / filename, MAX_FILE)
        require((expected_size is None or len(raw) == expected_size)
                and digest(raw) == expected_sha, "engine_object_bytes")
        observed[name] = {"path": path, "bytes": len(raw), "sha256": expected_sha}
    return {
        "schema": "pamolive.expat-engine-snapshot/1",
        "image_id": image_id,
        "archive_sha256_claimed_by_oci_reports": archive_sha,
        "first_report_sha256": digest(first_raw),
        "second_report_sha256": digest(second_raw),
        "objects": observed,
        "stopped_container_filesystem_hashed_on_host": True,
        "same_runner": True,
        "independent_oci_parser": False,
        "source_to_binary_proved": False,
        "product_qualified": False,
        "authorizes_exception": False,
        "publication_authorized": False,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--directory", required=True, type=Path)
    parser.add_argument("--first-report", required=True, type=Path)
    parser.add_argument("--second-report", required=True, type=Path)
    parser.add_argument("--image-id", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    receipt = verify(args.directory,
                     read_regular(args.first_report, MAX_REPORT),
                     read_regular(args.second_report, MAX_REPORT),
                     args.image_id)
    with args.output.open("xb") as stream:
        stream.write((json.dumps(receipt, sort_keys=True) + "\n").encode())


if __name__ == "__main__":
    main()
