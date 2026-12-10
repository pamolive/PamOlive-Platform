"""Cross-check four Expat image bodies with the system TAR implementation.

This is diagnostic DATA from the same archive and runner. It does not prove
source-to-binary provenance, independent transport, or advisory remediation.
"""

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import threading
from pathlib import Path

from deploy.expat_archive_target_reader import TARGETS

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


def strict_json(raw, cap):
    require(type(raw) is bytes and 0 < len(raw) <= cap,
            "external_tar_json_budget")

    def pairs(items):
        value = {}
        for key, item in items:
            require(key not in value, "external_tar_json_duplicate")
            value[key] = item
        return value

    def nonfinite(_value):
        raise ValueError("external_tar_json_nonfinite")

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                          parse_constant=nonfinite)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError("external_tar_json_invalid") from error


def regular(path, cap):
    row = Path(path).lstat()
    require(stat.S_ISREG(row.st_mode) and row.st_nlink == 1
            and 0 < row.st_size <= cap, "external_tar_regular")
    return row


def identity(row):
    return (row.st_dev, row.st_ino, row.st_mode, row.st_nlink,
            row.st_size, row.st_mtime_ns,
            row.st_ctime_ns if os.name == "posix" else None)


def read_regular(path, cap):
    path = Path(path)
    before = regular(path, cap)
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                         | getattr(os, "O_BINARY", 0))
    try:
        require(identity(os.fstat(descriptor)) == identity(before),
                "external_tar_file_changed")
        with os.fdopen(descriptor, "rb", closefd=False) as source:
            raw = source.read(cap + 1)
        require(len(raw) == before.st_size
                and identity(os.fstat(descriptor)) == identity(before)
                and identity(regular(path, cap)) == identity(before),
                "external_tar_file_changed")
        return raw
    finally:
        os.close(descriptor)


def command(tar, argv, cap, sink=None):
    """Stream bounded stdout; kill a stalled or excessive TAR subprocess."""
    require(type(cap) is int and cap > 0, "external_tar_budget")
    process = subprocess.Popen([tar, *argv], stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
    timed_out = threading.Event()

    def expire():
        timed_out.set()
        try:
            process.kill()
        except ProcessLookupError:
            pass

    timer = threading.Timer(120, expire)
    timer.start()
    count = 0
    output = io.BytesIO() if sink is None else sink
    try:
        while chunk := process.stdout.read(1024**2):
            count += len(chunk)
            if count > cap:
                process.kill()
                raise ValueError("external_tar_output_budget")
            output.write(chunk)
        require(process.wait(timeout=5) == 0 and not timed_out.is_set(),
                "external_tar_command")
        return output.getvalue() if sink is None else count
    finally:
        timer.cancel()
        if process.poll() is None:
            process.kill()
        process.wait()
        process.stdout.close()


def names(tar, archive, cap=32 * 1024**2):
    raw = command(tar, ["-tf", str(archive)], cap)
    # Windows bsdtar writes CRLF; require that every CR belongs to that pair.
    raw = raw.replace(b"\r\n", b"\n")
    # A valid TAR layer may contain no members; GNU tar then prints nothing.
    require(b"\0" not in raw, "external_tar_listing_nul")
    require(b"\r" not in raw, "external_tar_listing_cr")
    require(not raw or raw.endswith(b"\n"),
            "external_tar_listing_terminator")
    try:
        return raw.decode("utf-8").split("\n")[:-1]
    except UnicodeDecodeError as error:
        raise ValueError("external_tar_listing") from error


def canonical(name):
    require(type(name) is str and 0 < len(name) <= 4096
            and not name.startswith("/") and "\\" not in name
            and "\0" not in name and "\r" not in name,
            "external_tar_path")
    parts = [part for part in name.split("/") if part not in ("", ".")]
    require(parts and all(part != ".." for part in parts),
            "external_tar_path")
    return "/" + "/".join(parts)


def unique(mapping, target):
    matches = mapping.get(target, [])
    require(len(matches) == 1, "external_tar_member_identity")
    return matches[0]


def index(tar, archive):
    result = {}
    listed = names(tar, archive)
    require(len(listed) <= 100000, "external_tar_entry_budget")
    for name in listed:
        if name in (".", "./"):
            continue
        key = canonical(name)
        result.setdefault(key, []).append(name)
    return result


def extract(tar, archive, member, cap, sink=None):
    return command(tar, ["-xOf", str(archive), "--", member], cap, sink)


def layer_hash(source, target):
    """Hash the uncompressed layer; Docker-save layers are normally plain TAR."""
    with source.open("rb") as stream:
        magic = stream.read(2)
    opener = gzip.open if magic == b"\x1f\x8b" else open
    hasher = hashlib.sha256()
    count = 0
    with opener(source, "rb") as stream, target.open("xb") as output:
        while chunk := stream.read(1024**2):
            count += len(chunk)
            require(count <= MAX_LAYER, "external_tar_layer_budget")
            hasher.update(chunk)
            output.write(chunk)
    require(count >= 1024 and count % 512 == 0,
            "external_tar_layer_shape")
    return "sha256:" + hasher.hexdigest()


def whiteout_masks(path, target):
    parent, basename = path.rsplit("/", 1)
    if not basename.startswith(".wh."):
        return False
    if basename == ".wh..wh..opq":
        return target.startswith(parent.rstrip("/") + "/")
    masked = parent + "/" + basename[4:]
    return target == masked or target.startswith(masked + "/")


def inspect(archive, qualified, revision, tar="tar"):
    require(type(revision) is str and REVISION.fullmatch(revision),
            "external_tar_revision")
    require(type(qualified) is dict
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
            "external_tar_qualified")
    archive = Path(archive)
    before = regular(archive, MAX_ARCHIVE)
    require(shutil.which(tar) is not None, "external_tar_unavailable")
    version = command(tar, ["--version"], 4096).decode("utf-8", errors="replace")
    require("GNU tar" in version or "bsdtar" in version,
            "external_tar_implementation")
    with archive.open("rb") as source:
        archive_hash = hashlib.file_digest(source, "sha256").hexdigest()
    require(archive_hash == qualified["archive_sha256"]
            and identity(regular(archive, MAX_ARCHIVE)) == identity(before),
            "external_tar_archive_changed")
    outer = index(tar, archive)
    manifest = strict_json(extract(tar, archive, unique(outer, "/manifest.json"),
                                   65536), 65536)
    require(type(manifest) is list and len(manifest) == 1
            and type(manifest[0]) is dict, "external_tar_manifest")
    item = manifest[0]
    require(item.get("RepoTags") == ["pamolive-platform:ci"]
            and type(item.get("Config")) is str
            and type(item.get("Layers")) is list
            and 0 < len(item["Layers"]) <= 128
            and len(set(item["Layers"])) == len(item["Layers"]),
            "external_tar_manifest")
    config_raw = extract(tar, archive, unique(outer, canonical(item["Config"])),
                         2 * 1024**2)
    require("sha256:" + digest(config_raw) == qualified["image_id"],
            "external_tar_config_hash")
    config = strict_json(config_raw, 2 * 1024**2)
    config_object = config.get("config") if type(config) is dict else None
    labels = config_object.get("Labels", {}) if type(config_object) is dict else None
    require(type(config) is dict and config.get("os") == "linux"
            and config.get("architecture") == "amd64"
            and type(labels) is dict
            and labels.get("org.opencontainers.image.revision") == revision
            and labels.get("org.opencontainers.image.source")
            == "https://github.com/pamolive/PamOlive-Platform"
            and labels.get("io.pamolive.source.license") == "AGPL-3.0-or-later",
            "external_tar_config")
    rootfs = config.get("rootfs")
    diff_ids = rootfs.get("diff_ids") if type(rootfs) is dict else None
    require(type(diff_ids) is list and len(diff_ids) == len(item["Layers"]),
            "external_tar_diff_ids")
    state = {name: None for name in TARGETS}
    empty_layers = 0
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        for offset, (layer, diff_id) in enumerate(zip(item["Layers"], diff_ids)):
            require(type(layer) is str and type(diff_id) is str
                    and re.fullmatch(r"sha256:[0-9a-f]{64}", diff_id),
                    "external_tar_layer_identity")
            raw_path = root / f"layer-{offset}.raw"
            with raw_path.open("xb") as output:
                extract(tar, archive, unique(outer, canonical(layer)), MAX_ARCHIVE, output)
            plain_path = root / f"layer-{offset}.tar"
            require(layer_hash(raw_path, plain_path) == diff_id,
                    "external_tar_diff_id")
            members = index(tar, plain_path)
            if not members:
                empty_layers += 1
            for name, target in TARGETS.items():
                path = canonical(target.lstrip("/"))
                if any(whiteout_masks(member, path) for member in members):
                    state[name] = None
                if path in members:
                    body = extract(tar, plain_path, unique(members, path), MAX_TARGET)
                    require(body, "external_tar_target_type")
                    state[name] = {"path": target, "bytes": len(body),
                                   "sha256": digest(body)}
            raw_path.unlink()
            plain_path.unlink()
    require(all(value is not None for value in state.values()),
            "external_tar_target_missing")
    require(identity(regular(archive, MAX_ARCHIVE)) == identity(before),
            "external_tar_archive_changed")
    return {"schema": "pamolive.expat-external-tar-crosscheck/1",
            "revision": revision, "image_id": qualified["image_id"],
            "archive_sha256": archive_hash,
            "tar_implementation": version.splitlines()[0], "objects": state,
            "empty_layers": empty_layers,
            "independent_tar_implementation": True,
            "independent_runner_or_transport": False,
            "source_to_binary_proved": False, "product_qualified": False,
            "publication_authorized": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--qualified-report", type=Path, required=True)
    parser.add_argument("--export-dir", type=Path, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--tar", default="tar")
    args = parser.parse_args(argv)
    qualified = strict_json(read_regular(args.qualified_report, 16384), 16384)
    result = inspect(args.archive, qualified, args.revision, args.tar)
    require(args.export_dir.is_dir() and not args.export_dir.is_symlink()
            and {entry.name for entry in args.export_dir.iterdir()}
            == {*TARGETS, "manifest.json", "second-pass.json"},
            "external_tar_export_closure")
    exported = strict_json(read_regular(args.export_dir / "manifest.json", 16384),
                           16384)
    require(type(exported) is dict
            and exported.get("schema") == "pamolive.expat-product-byte-export/1"
            and exported.get("revision") == args.revision
            and exported.get("image_id") == result["image_id"]
            and exported.get("archive_sha256_claimed_by_ci") == result["archive_sha256"]
            and type(exported.get("members")) is list
            and len(exported["members"]) == len(TARGETS),
            "external_tar_export_identity")
    observed = set()
    for row in exported["members"]:
        name = row.get("name")
        require(name in result["objects"] and name not in observed,
                "external_tar_export_members")
        observed.add(name)
        expected = result["objects"][name]
        body = read_regular(args.export_dir / name, MAX_TARGET)
        require(row.get("source_path") == expected["path"]
                and row.get("bytes") == expected["bytes"] == len(body)
                and row.get("sha256") == expected["sha256"] == digest(body),
                "external_tar_export_mismatch")
    require(observed == set(TARGETS), "external_tar_export_members")
    result["four_exported_bodies_equal"] = True
    with args.output.open("xb") as output:
        output.write((json.dumps(result, sort_keys=True) + "\n").encode())


if __name__ == "__main__":
    main()
