"""Separate, fail-closed read of four Expat objects from a Docker-save archive.

This diagnostic uses stdlib tarfile but no PamOlive image/layer parser. It is a
second application-level interpretation of the same archive on the same runner,
not an independent TAR implementation, source-to-binary proof, or VEX decision.
"""

import argparse
import gzip
import hashlib
import json
import os
import re
import stat
import tarfile
from pathlib import Path

TARGETS = {
    "runtime.deb": (
        "/usr/share/pamolive/expat4/packages/runtime/"
        "libexpat1_2.10.0-1+pamolive5_amd64.deb"
    ),
    "sdk.deb": (
        "/usr/share/pamolive/expat4/packages/sdk/"
        "libexpat1-dev_2.10.0-1+pamolive5_amd64.deb"
    ),
    "libexpat.so.1.13.1": "/usr/lib/x86_64-linux-gnu/libexpat.so.1.13.1",
    "libexpatw.so.1.13.1": "/usr/lib/x86_64-linux-gnu/libexpatw.so.1.13.1",
}
MAX_ARCHIVE = 2 * 1024**3
MAX_LAYER = 4 * 1024**3
MAX_TARGET = 2 * 1024**2
HASH = re.compile(r"[0-9a-f]{64}\Z")
REVISION = re.compile(r"[0-9a-f]{40}\Z")


def require(value, reason):
    if not value:
        raise ValueError(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(row):
    return (row.st_dev, row.st_ino, row.st_mode, row.st_nlink,
            row.st_size, row.st_mtime_ns,
            row.st_ctime_ns if os.name == "posix" else None)


def strict_json(raw, maximum):
    require(type(raw) is bytes and 0 < len(raw) <= maximum, "target_reader_json_budget")

    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "target_reader_json_duplicate")
            result[key] = value
        return result

    def nonfinite(_value):
        raise ValueError("target_reader_json_nonfinite")

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                          parse_constant=nonfinite)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError("target_reader_json_invalid") from error


class GuardedInfo(tarfile.TarInfo):
    """Cap TAR extensions before the stdlib parser consumes their payload."""

    @classmethod
    def _checked(cls, item):
        require(item.type != tarfile.GNUTYPE_SPARSE, "target_reader_sparse")
        extensions = {tarfile.XHDTYPE, tarfile.XGLTYPE,
                      tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK,
                      tarfile.SOLARIS_XHDTYPE}
        require(item.type not in extensions or 0 <= item.size <= 65536,
                "target_reader_extension_budget")
        return item

    @classmethod
    def frombuf(cls, buf, encoding, errors):
        return cls._checked(super().frombuf(buf, encoding, errors))

    @classmethod
    def _frombuf(cls, buf, encoding, errors, **kwargs):
        parent = super()
        item = (parent._frombuf(buf, encoding, errors, **kwargs)
                if hasattr(parent, "_frombuf") else parent.frombuf(buf, encoding, errors))
        return cls._checked(item)

    def _reject_sparse(self, *args, **kwargs):
        raise ValueError("target_reader_sparse")

    _proc_gnusparse_00 = _reject_sparse
    _proc_gnusparse_01 = _reject_sparse
    _proc_gnusparse_10 = _reject_sparse


def path(name, *, root=False):
    require(type(name) is str and 0 < len(name) <= 4096
            and not name.startswith("/") and "\\" not in name
            and "\x00" not in name, "target_reader_path")
    parts = [part for part in name.split("/") if part not in ("", ".")]
    require((parts or root) and all(part != ".." for part in parts),
            "target_reader_path")
    return "/" + "/".join(parts)


def descends(child, parent):
    return child == parent or child.startswith(parent.rstrip("/") + "/")


class HashReader:
    def __init__(self, source):
        self.source = source
        self.sha = hashlib.sha256()
        self.count = 0
        self.tail = b""
        self.last_nonzero_end = 0

    def read(self, size=-1):
        require(size is not None and 0 <= size <= 1024**2,
                "target_reader_read_budget")
        block = self.source.read(size)
        start = self.count
        self.count += len(block)
        require(self.count <= MAX_LAYER, "target_reader_layer_budget")
        self.sha.update(block)
        self.tail = (self.tail + block)[-1024:]
        nonzero = len(block.rstrip(b"\0"))
        if nonzero:
            self.last_nonzero_end = start + nonzero
        return block


def member_bytes(bundle, member, maximum):
    require(member.isfile() and 0 <= member.size <= maximum,
            "target_reader_member_budget")
    stream = bundle.extractfile(member)
    require(stream is not None, "target_reader_member_missing")
    with stream:
        raw = stream.read(maximum + 1)
    require(len(raw) == member.size, "target_reader_member_truncated")
    return raw


def small_regular(pathname, maximum):
    pathname = Path(pathname)
    before = pathname.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and 0 < before.st_size <= maximum,
            "target_reader_report_regular")
    fd = os.open(pathname, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_BINARY", 0))
    try:
        require(identity(os.fstat(fd)) == identity(before),
                "target_reader_report_changed")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(maximum + 1)
        require(len(raw) == before.st_size
                and identity(os.fstat(fd)) == identity(before)
                and identity(pathname.lstat()) == identity(before),
                "target_reader_report_changed")
        return raw
    finally:
        os.close(fd)


def read_layer(stream, expected_diff_id, state, ancestors):
    magic = stream.read(2)
    stream.seek(0)
    decoded = gzip.GzipFile(fileobj=stream, mode="rb") if magic == b"\x1f\x8b" else stream
    reader = HashReader(decoded)
    seen, touched = set(), set()
    count = 0
    data_end = 0
    try:
        with tarfile.open(fileobj=reader, mode="r|", tarinfo=GuardedInfo) as layer:
            for entry in layer:
                require(entry.sparse is None, "target_reader_sparse")
                data_end = max(data_end, entry.offset_data
                               + ((entry.size + 511) // 512) * 512)
                count += 1
                require(count <= 100000 and entry.size >= 0,
                        "target_reader_entry_budget")
                name = path(entry.name, root=entry.isdir())
                if name == "/":
                    continue
                require(name not in seen, "target_reader_duplicate_path")
                seen.add(name)
                basename = name.rsplit("/", 1)[-1]
                if basename.startswith(".wh."):
                    require(basename == ".wh..wh..opq" or len(basename) > 4,
                            "target_reader_whiteout_name")
                    require(entry.isfile() and entry.size == 0,
                            "target_reader_whiteout_type")
                    parent = name.rsplit("/", 1)[0] or "/"
                    masked = (parent if basename == ".wh..wh..opq" else
                              parent.rstrip("/") + "/" + basename[4:])
                    for target in state:
                        covered = (descends(target, masked) and target != masked
                                   if basename == ".wh..wh..opq" else
                                   descends(target, masked))
                        if covered and target not in touched:
                            state[target] = None
                    continue
                if name in ancestors:
                    require(entry.isdir(), "target_reader_ambiguous_ancestor")
                if name in state:
                    require(entry.isfile() and 0 < entry.size <= MAX_TARGET,
                            "target_reader_target_type")
                    state[name] = member_bytes(layer, entry, MAX_TARGET)
                    touched.add(name)
                elif name in ancestors:
                    touched.add(name)
        while reader.read(1024**2):
            pass
        require(reader.count >= 1024 and reader.count % 512 == 0
                and reader.tail == b"\0" * 1024,
                "target_reader_layer_truncated")
        require(reader.last_nonzero_end <= data_end,
                "target_reader_layer_suffix")
        require("sha256:" + reader.sha.hexdigest() == expected_diff_id,
                "target_reader_diff_id")
    finally:
        if decoded is not stream:
            decoded.close()


def inspect(archive, qualified, revision):
    require(type(revision) is str and REVISION.fullmatch(revision),
            "target_reader_revision")
    require(type(qualified) is dict and set(qualified) == {
                "schema", "source", "revision", "platform", "image_id",
                "archive_sha256"}
            and qualified.get("schema") == "pamolive.qualified-image/1"
            and qualified.get("source")
            == "https://github.com/pamolive/PamOlive-Platform"
            and qualified.get("revision") == revision
            and qualified.get("platform") == "linux/amd64"
            and type(qualified.get("image_id")) is str
            and qualified["image_id"].startswith("sha256:")
            and HASH.fullmatch(qualified["image_id"][7:])
            and type(qualified.get("archive_sha256")) is str
            and HASH.fullmatch(qualified["archive_sha256"]),
            "target_reader_qualified_identity")
    archive = Path(archive)
    before = archive.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and 0 < before.st_size <= MAX_ARCHIVE,
            "target_reader_archive_regular")
    fd = os.open(archive, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_BINARY", 0))
    try:
        require(identity(os.fstat(fd)) == identity(before),
                "target_reader_archive_changed")
        with os.fdopen(fd, "rb", closefd=False) as source:
            archive_hash = hashlib.sha256()
            tail = b""
            archive_last_nonzero_end = 0
            offset = 0
            while block := source.read(1024**2):
                archive_hash.update(block)
                tail = (tail + block)[-1024:]
                nonzero = len(block.rstrip(b"\0"))
                if nonzero:
                    archive_last_nonzero_end = offset + nonzero
                offset += len(block)
            require(archive_hash.hexdigest() == qualified["archive_sha256"],
                    "target_reader_archive_hash")
            require(before.st_size >= 1024 and before.st_size % 512 == 0
                    and tail == b"\0" * 1024,
                    "target_reader_archive_truncated")
            source.seek(0)
            with tarfile.open(fileobj=source, mode="r:", tarinfo=GuardedInfo) as outer:
                members = {}
                outer_data_end = 0
                for entry in outer:
                    outer_data_end = max(outer_data_end, entry.offset_data
                                         + ((entry.size + 511) // 512) * 512)
                    name = path(entry.name)
                    require(name not in members and len(members) < 2048,
                            "target_reader_outer_duplicate_or_budget")
                    members[name] = entry
                require(archive_last_nonzero_end <= outer_data_end,
                        "target_reader_archive_suffix")
                manifest = strict_json(member_bytes(
                    outer, members["/manifest.json"], 65536), 65536)
                require(type(manifest) is list and len(manifest) == 1
                        and type(manifest[0]) is dict,
                        "target_reader_manifest")
                item = manifest[0]
                require(type(item.get("Config")) is str
                        and item.get("RepoTags") == ["pamolive-platform:ci"]
                        and type(item.get("Layers")) is list
                        and 0 < len(item["Layers"]) <= 128
                        and len(set(item["Layers"])) == len(item["Layers"]),
                        "target_reader_manifest")
                config_name = path(item["Config"])
                require(config_name in members and config_name != "/manifest.json"
                        and config_name not in {path(name) for name in item["Layers"]},
                        "target_reader_config_missing")
                config_raw = member_bytes(outer, members[config_name], 2 * 1024**2)
                require("sha256:" + digest(config_raw) == qualified["image_id"],
                        "target_reader_config_hash")
                config = strict_json(config_raw, 2 * 1024**2)
                require(type(config) is dict and config.get("os") == "linux"
                        and config.get("architecture") == "amd64"
                        and type(config.get("rootfs")) is dict
                        and config["rootfs"].get("type") == "layers"
                        and type(config["rootfs"].get("diff_ids")) is list
                        and len(config["rootfs"]["diff_ids"]) == len(item["Layers"]),
                        "target_reader_config")
                require(type(config.get("config")) is dict,
                        "target_reader_config")
                labels = config["config"].get("Labels", {})
                require(type(labels) is dict
                        and labels.get("org.opencontainers.image.revision") == revision
                        and labels.get("org.opencontainers.image.source")
                        == "https://github.com/pamolive/PamOlive-Platform"
                        and labels.get("io.pamolive.source.license") == "AGPL-3.0-or-later",
                        "target_reader_labels")
                state = {target: None for target in TARGETS.values()}
                ancestors = {"/" + "/".join(target.strip("/").split("/")[:index])
                             for target in state
                             for index in range(1, len(target.strip("/").split("/")))}
                for name, diff_id in zip(item["Layers"], config["rootfs"]["diff_ids"]):
                    layer_name = path(name)
                    require(layer_name in members and members[layer_name].isfile()
                            and type(diff_id) is str
                            and re.fullmatch(r"sha256:[0-9a-f]{64}", diff_id),
                            "target_reader_layer_identity")
                    with outer.extractfile(members[layer_name]) as layer_stream:
                        read_layer(layer_stream, diff_id, state, ancestors)
                require(all(value is not None for value in state.values()),
                        "target_reader_target_missing")
        require(identity(os.fstat(fd)) == identity(before)
                and identity(archive.lstat()) == identity(before),
                "target_reader_archive_changed")
        return {
            "schema": "pamolive.expat-archive-target-read/1",
            "revision": revision,
            "image_id": qualified["image_id"],
            "archive_sha256": qualified["archive_sha256"],
            "objects": {label: {"path": target, "bytes": len(state[target]),
                                "sha256": digest(state[target])}
                        for label, target in TARGETS.items()},
            "separate_application_layer_reader": True,
            "independent_tar_implementation": False,
            "independent_runner_or_transport": False,
            "second_pass_receipt_verified": False,
            "source_to_binary_proved": False,
            "product_qualified": False,
            "publication_authorized": False,
        }
    finally:
        os.close(fd)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--qualified-report", type=Path, required=True)
    parser.add_argument("--export-dir", type=Path, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    qualified = strict_json(small_regular(args.qualified_report, 16384), 16384)
    result = inspect(args.archive, qualified, args.revision)
    export_dir = args.export_dir
    require(export_dir.is_dir() and not export_dir.is_symlink()
            and {entry.name for entry in export_dir.iterdir()}
            == {*TARGETS, "manifest.json", "second-pass.json"},
            "target_reader_export_closure")
    exported = strict_json(small_regular(export_dir / "manifest.json", 16384), 16384)
    require(type(exported) is dict
            and exported.get("schema") == "pamolive.expat-product-byte-export/1"
            and exported.get("revision") == args.revision
            and exported.get("image_id") == result["image_id"]
            and exported.get("archive_sha256_claimed_by_ci") == result["archive_sha256"]
            and type(exported.get("members")) is list
            and len(exported["members"]) == len(TARGETS),
            "target_reader_export_identity")
    expected = result["objects"]
    observed = {}
    for member in exported["members"]:
        require(type(member) is dict and type(member.get("name")) is str
                and member["name"] in expected
                and member["name"] not in observed,
                "target_reader_export_members")
        observed[member["name"]] = member
        require(member.get("source_path") == expected[member["name"]]["path"]
                and member.get("bytes") == expected[member["name"]]["bytes"]
                and member.get("sha256") == expected[member["name"]]["sha256"],
                "target_reader_export_byte_difference")
        raw = small_regular(export_dir / member["name"], MAX_TARGET)
        require(len(raw) == expected[member["name"]]["bytes"]
                and digest(raw) == expected[member["name"]]["sha256"],
                "target_reader_export_body_difference")
    require(set(observed) == set(expected), "target_reader_export_members")
    result["four_exported_bodies_equal"] = True
    with args.output.open("xb") as stream:
        stream.write((json.dumps(result, sort_keys=True) + "\n").encode())


if __name__ == "__main__":
    main()
