"""Acquire the pinned, pure-Perl CPAN::Meta::YAML 0.021 repair."""

import hashlib
import io
import json
import sys
import tarfile
import urllib.request
from pathlib import Path

SOURCE_URL = (
    "https://cpan.metacpan.org/authors/id/E/ET/ETHER/"
    "CPAN-Meta-YAML-0.021.tar.gz"
)
ARCHIVE_SHA256 = "552569d2c6167ae1e00e017b37a32e431f80cf7855d11b1fcbd43a826f4a6d3f"
MODULE_SHA256 = "0adc8e641a3b126b977b17c938a0b49e89935d8453880f012ca5c551c0b0060f"
MODULE_MEMBER = "CPAN-Meta-YAML-0.021/lib/CPAN/Meta/YAML.pm"
METADATA_MEMBER = "CPAN-Meta-YAML-0.021/META.json"
MAX_ARCHIVE_BYTES = 65536
MAX_MEMBER_BYTES = 32768


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def read_member(archive, name):
    member = archive.getmember(name)
    if not member.isfile() or not 0 < member.size <= MAX_MEMBER_BYTES:
        raise ValueError("cpan_meta_yaml_member")
    stream = archive.extractfile(member)
    if stream is None:
        raise ValueError("cpan_meta_yaml_member")
    data = stream.read(MAX_MEMBER_BYTES + 1)
    if len(data) != member.size:
        raise ValueError("cpan_meta_yaml_member")
    return data


def verify_archive(raw, *, archive_sha256=ARCHIVE_SHA256, module_sha256=MODULE_SHA256):
    if not 0 < len(raw) <= MAX_ARCHIVE_BYTES or sha256(raw) != archive_sha256:
        raise ValueError("cpan_meta_yaml_archive_digest")
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        metadata = json.loads(read_member(archive, METADATA_MEMBER))
        if (
            metadata.get("name") != "CPAN-Meta-YAML"
            or metadata.get("version") != "0.021"
            or metadata.get("license") != ["perl_5"]
        ):
            raise ValueError("cpan_meta_yaml_metadata")
        module = read_member(archive, MODULE_MEMBER)
    if (
        sha256(module) != module_sha256
        or b"$CPAN::Meta::YAML::VERSION = '0.021';" not in module
        or b"$string =~ s/\\s+\\z//;" not in module
        or b"$string =~ s/\\s*\\z//;" in module
    ):
        raise ValueError("cpan_meta_yaml_module_digest")
    return module


def acquire(destination):
    with urllib.request.urlopen(SOURCE_URL, timeout=30) as response:
        raw = response.read(MAX_ARCHIVE_BYTES + 1)
    module = verify_archive(raw)
    destination.mkdir(parents=True, exist_ok=True)
    (destination / "YAML.pm").write_bytes(module)
    (destination / "receipt.json").write_text(
        json.dumps(
            {
                "schema": "pamolive.cpan-meta-yaml-source.v1",
                "source": SOURCE_URL,
                "distribution": "CPAN-Meta-YAML-0.021",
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
        raise SystemExit("usage: perl_cpan_meta_yaml_source.py DESTINATION")
    acquire(Path(sys.argv[1]))
