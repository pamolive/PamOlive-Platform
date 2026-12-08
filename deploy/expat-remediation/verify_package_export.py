"""Pure, bounded verifier for the Expat package transport in native evidence.

Pins identify previously observed bytes, not a causal source-to-binary proof.
SOURCE-REBUILD/3 is historical DATA and is never an authority for these pins.
The caller must separately freeze and rehash the outer artifact before any
product qualification; this verifier reports a snapshot of the bytes it read.
"""

import hashlib
import io
import json
import os
import stat
import sys
import tarfile
from pathlib import Path, PurePosixPath

VERSION = "2.10.0-1+pamolive3"
ARCH = "amd64"
# External review target: PR #111 image report from run 48055423294,
# config sha256:508bfc1be745f6fb462fbd8e82e3e60e094f0f65feec4089d47a0309df694058.
# These pins are code/CI inputs, not values learned from SOURCE-REBUILD/3.
PINS = {
    f"libexpat1_{VERSION}_{ARCH}.deb": (
        131908,
        "831a9558bbb11aac550a0e7c9489d2ffda60326c05d26dcf38aa1d0a97d93474",
    ),
    f"libexpat1-dev_{VERSION}_{ARCH}.deb": (
        190428,
        "b6ba798ac7574a80f812e85e26eeeadef6ff0f903f1de08ed807e8cce0d7b7cb",
    ),
}
INNER_PATH = "build/packages.tar"
MAX_OUTER = 8 * 1024**2
MAX_INNER = 1 * 1024**2
MAX_MEMBERS = 300


def require(value, code):
    if not value:
        raise ValueError(code)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def read_regular(path, maximum):
    path = Path(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
            0 < before.st_size <= maximum and not path.is_symlink(), "archive_file_budget")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        require((opened.st_dev, opened.st_ino, opened.st_size, opened.st_mode) ==
                (before.st_dev, before.st_ino, before.st_size, before.st_mode), "archive_changed")
        raw = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
    require(len(raw) == before.st_size and len(raw) <= maximum and
            (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) ==
            (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns),
            "archive_changed")
    return raw


def members(raw, maximum, *, outer):
    require(type(raw) is bytes and 0 < len(raw) <= maximum and len(raw) % 512 == 0,
            "tar_budget")
    found = []
    position = 0
    names = set()
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for member in archive:
            require(len(found) < MAX_MEMBERS, "tar_member_budget")
            name = member.name
            path = PurePosixPath(name)
            require(name and name == str(path) and not path.is_absolute() and
                    ".." not in path.parts and "\\" not in name and name not in names and
                    member.offset == position and member.offset_data == position + 512,
                    "tar_member_layout")
            names.add(name)
            require(member.isfile() or member.isdir(), "tar_link_or_special")
            if not outer:
                require(member.isfile(), "package_tar_file_only")
            end = member.offset_data + member.size
            padded = (end + 511) & ~511
            require(padded <= len(raw) and not any(raw[end:padded]), "tar_member_padding")
            if member.isdir():
                require(member.size == 0, "tar_directory_size")
                body = None
            else:
                require(member.size <= maximum, "tar_member_size")
                body = archive.extractfile(member).read(maximum + 1)
                require(len(body) == member.size, "tar_member_short")
            found.append((member, body))
            position = padded
    require(len(raw) - position >= 1024 and not any(raw[position:]), "tar_trailing_bytes")
    return found


def canonical_package_tar(rows):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:", format=tarfile.USTAR_FORMAT) as archive:
        for name in PINS:
            body = rows[name]
            member = tarfile.TarInfo(name)
            member.size = len(body)
            member.mode = 0o644
            member.uid = member.gid = member.mtime = 0
            archive.addfile(member, io.BytesIO(body))
    return stream.getvalue()


def verify_package_tar(raw):
    rows = members(raw, MAX_INNER, outer=False)
    require([member.name for member, _ in rows] == list(PINS), "package_name_version_arch_closure")
    bodies = {}
    for member, body in rows:
        size, expected = PINS[member.name]
        require(member.size == size and digest(body) == expected, "package_size_or_sha256")
        bodies[member.name] = body
    require(raw == canonical_package_tar(bodies), "package_tar_noncanonical")
    return {
        "schema": "pamolive.expat-package-export-observation/1",
        "archive_sha256": digest(raw),
        "packages": [
            {"name": name, "version": VERSION, "architecture": ARCH,
             "bytes": PINS[name][0], "sha256": PINS[name][1]}
            for name in PINS
        ],
        "source_to_binary_proved": False,
        "product_qualified": False,
        "authorizes_exception": False,
    }


def verify_evidence(raw):
    rows = members(raw, MAX_OUTER, outer=True)
    require(not any(member.name.startswith("build/packages") and member.name != INNER_PATH
                    for member, _ in rows), "package_export_namespace")
    matches = [(member, body) for member, body in rows if member.name == INNER_PATH]
    require(len(matches) == 1 and matches[0][0].isfile(), "package_export_missing")
    return {**verify_package_tar(matches[0][1]), "outer_archive_sha256": digest(raw)}


if __name__ == "__main__":
    require(len(sys.argv) == 3, "usage_evidence_tar_new_json")
    result = verify_evidence(read_regular(sys.argv[1], MAX_OUTER))
    with Path(sys.argv[2]).open("x", encoding="utf-8") as stream:
        json.dump(result, stream, sort_keys=True, indent=2)
        stream.write("\n")
