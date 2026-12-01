"""Normalize the Rust SBOM metadata of our locally built cryptography wheel."""

import argparse
import base64
import csv
import hashlib
import io
import json
import stat
import uuid
import zipfile
from email.parser import BytesParser
from pathlib import Path

from deploy import embedded_openssl, python_materials
from deploy.qualify_image_scan import json_bytes

VERSION = embedded_openssl.PACKAGE_VERSION
FILENAME = f"cryptography-{VERSION}-cp312-abi3-linux_x86_64.whl"
DIST_INFO = f"cryptography-{VERSION}.dist-info"
SBOM = f"{DIST_INFO}/sboms/cryptography-rust.cyclonedx.json"
RECORD = f"{DIST_INFO}/RECORD"
METADATA = f"{DIST_INFO}/METADATA"
WHEEL = f"{DIST_INFO}/WHEEL"
TIMESTAMP = "2026-12-01T00:00:00Z"
ZIP_TIMESTAMP = (2026, 12, 1, 0, 0, 0)


def sha256_record(value):
    digest = hashlib.sha256(value).digest()
    return "sha256=" + base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def verify_record(files):
    rows = list(csv.reader(io.StringIO(files[RECORD].decode("utf-8")), strict=True))
    python_materials.require(
        len(rows) == len(files)
        and all(len(row) == 3 for row in rows)
        and {row[0] for row in rows} == files.keys(),
        "cryptography_wheel_record_set",
    )
    for path, digest, size in rows:
        expected = (
            ("", "")
            if path == RECORD
            else (
                sha256_record(files[path]),
                str(len(files[path])),
            )
        )
        python_materials.require((digest, size) == expected, "cryptography_wheel_record_digest")


def canonical_sbom(raw):
    value = json_bytes(raw, maximum=python_materials.MAX_JSON)
    python_materials.require(
        type(value) is dict
        and value.get("bomFormat") == "CycloneDX"
        and type(value.get("metadata")) is dict
        and type(value["metadata"].get("timestamp")) is str
        and type(value.get("serialNumber")) is str
        and value["serialNumber"].startswith("urn:uuid:"),
        "cryptography_wheel_sbom_metadata",
    )
    value["metadata"]["timestamp"] = TIMESTAMP
    del value["serialNumber"]
    subject = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    value["serialNumber"] = uuid.uuid5(uuid.NAMESPACE_URL, subject).urn
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
    ).encode("ascii")


def normalize(source, destination):
    python_materials.require(
        source.name == destination.name == FILENAME, "cryptography_wheel_filename"
    )
    data = python_materials.regular(source)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        members, names = python_materials.wheel_members(archive)
        python_materials.require(
            {RECORD, SBOM, METADATA, WHEEL} <= names
            and not names.intersection({RECORD + ".jws", RECORD + ".p7s"})
            and all(not item.is_dir() for item in members),
            "cryptography_wheel_entries",
        )
        files = {item.filename: archive.read(item) for item in members}
        modes = {item.filename: (item.external_attr >> 16) & 0o777 for item in members}
    verify_record(files)
    metadata = BytesParser().parsebytes(files[METADATA], headersonly=True)
    wheel = BytesParser().parsebytes(files[WHEEL], headersonly=True)
    python_materials.require(
        metadata.get_all("Name") == ["cryptography"]
        and metadata.get_all("Version") == [VERSION]
        and wheel.get_all("Tag") == ["cp312-abi3-linux_x86_64"]
        and wheel.get_all("Root-Is-Purelib") == ["false"],
        "cryptography_wheel_metadata",
    )
    files[SBOM] = canonical_sbom(files[SBOM])
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\n")
    for name in sorted(files):
        record = (
            (name, "", "")
            if name == RECORD
            else (
                name,
                sha256_record(files[name]),
                str(len(files[name])),
            )
        )
        writer.writerow(record)
    files[RECORD] = buffer.getvalue().encode("utf-8")
    verify_record(files)
    with zipfile.ZipFile(destination, "x", compression=zipfile.ZIP_STORED) as archive:
        # Storing members avoids dependence on the host's deflate implementation.
        for name, payload in sorted(files.items()):
            info = zipfile.ZipInfo(name, date_time=ZIP_TIMESTAMP)
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | modes[name]) << 16
            archive.writestr(info, payload)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    normalize(args.source, args.destination)


if __name__ == "__main__":
    main()
