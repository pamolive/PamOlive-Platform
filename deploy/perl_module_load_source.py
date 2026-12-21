"""Acquire the pinned, pure-Perl Module::Load 0.40 CVE repair."""

import hashlib
import io
import json
import sys
import tarfile
import urllib.request
from pathlib import Path

SOURCE_URL = "https://cpan.metacpan.org/authors/id/B/BI/BINGOS/Module-Load-0.40.tar.gz"
ARCHIVE_SHA256 = "07aa8d6b8ceeac098e82f6537646e2a39c4cfce051ae43b4c0e9ca5d598a2d45"
MODULE_SHA256 = "9e5fdc4a9afe31243056c69a9bd1e6b642181697c9ea54e4c2f04b4d6d5f35a8"
MODULE_MEMBER = "Module-Load-0.40/lib/Module/Load.pm"
METADATA_MEMBER = "Module-Load-0.40/META.json"
MAX_ARCHIVE_BYTES = 32768
MAX_MEMBER_BYTES = 16384


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def read_member(archive, name):
    member = archive.getmember(name)
    if not member.isfile() or not 0 < member.size <= MAX_MEMBER_BYTES:
        raise ValueError("perl_module_load_member")
    stream = archive.extractfile(member)
    if stream is None:
        raise ValueError("perl_module_load_member")
    data = stream.read(MAX_MEMBER_BYTES + 1)
    if len(data) != member.size:
        raise ValueError("perl_module_load_member")
    return data


def verify_archive(raw, *, archive_sha256=ARCHIVE_SHA256, module_sha256=MODULE_SHA256):
    if not 0 < len(raw) <= MAX_ARCHIVE_BYTES or sha256(raw) != archive_sha256:
        raise ValueError("perl_module_load_archive_digest")
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        metadata = json.loads(read_member(archive, METADATA_MEMBER))
        if (
            metadata.get("name") != "Module-Load"
            or metadata.get("version") != "0.40"
            or metadata.get("license") != ["perl_5"]
        ):
            raise ValueError("perl_module_load_metadata")
        module = read_member(archive, MODULE_MEMBER)
    if sha256(module) != module_sha256 or b"our $VERSION = '0.40';" not in module:
        raise ValueError("perl_module_load_module_digest")
    return module


def acquire(destination):
    with urllib.request.urlopen(SOURCE_URL, timeout=30) as response:
        raw = response.read(MAX_ARCHIVE_BYTES + 1)
    module = verify_archive(raw)
    destination.mkdir(parents=True, exist_ok=True)
    (destination / "Load.pm").write_bytes(module)
    (destination / "receipt.json").write_text(
        json.dumps(
            {
                "schema": "pamolive.perl-module-load-source.v1",
                "source": SOURCE_URL,
                "distribution": "Module-Load-0.40",
                "archive_sha256": ARCHIVE_SHA256,
                "module_sha256": MODULE_SHA256,
            },
            sort_keys=True,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: perl_module_load_source.py DESTINATION")
    acquire(Path(sys.argv[1]))
