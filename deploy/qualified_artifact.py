"""Bind a release ZIP to one successful main CI attempt before Docker sees it."""

import argparse
import hashlib
import json
import os
import re
import stat
import struct
import sys
import zipfile
from datetime import datetime
from pathlib import Path

from deploy import qualified_image

MAX_ZIP_SIZE = qualified_image.MAX_ARCHIVE_SIZE + 1024**2
MAX_LISTING_SIZE = 2 * 1024**2
MAX_RUN_SIZE = 512 * 1024
MAX_SELECTION_SIZE = 4096
MAX_CENTRAL_DIRECTORY = 16384
FILES = frozenset({qualified_image.ARCHIVE, qualified_image.METADATA})
SCHEMA = "pamolive.qualified-artifact-selection/1"


class ArtifactError(ValueError):
    """A bounded refusal without remote response bodies or archive contents."""


def require(condition, code):
    if not condition:
        raise ArtifactError(code)


def strict_json_file(path, limit):
    path = Path(path)
    require(path.is_file() and not path.is_symlink(), "metadata_file")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    require(0 < len(raw) <= limit, "metadata_size")

    def unique(rows):
        result = {}
        for key, value in rows:
            require(key not in result, "metadata_duplicate_key")
            result[key] = value
        return result

    try:
        return json.loads(raw, object_pairs_hook=unique)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ArtifactError("metadata_json") from error


def artifact_name(revision, run_id, attempt):
    return f"pamolive-linux-amd64-{revision}-{run_id}-{attempt}"


def timestamp(value):
    require(
        type(value) is str
        and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value),
        "timestamp_format",
    )
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as error:
        raise ArtifactError("timestamp_value") from error


def select(run, attempt_run, listing, *, revision, run_id):
    require(type(revision) is str and qualified_image.REVISION.fullmatch(revision), "revision")
    require(type(run_id) is int and run_id > 0, "run_id")
    require(
        type(run) is dict and type(attempt_run) is dict and type(listing) is dict,
        "metadata_shape",
    )
    attempt = run.get("run_attempt")
    repository = run.get("repository")
    head_repository = run.get("head_repository")
    attempt_repository = attempt_run.get("repository")
    attempt_head_repository = attempt_run.get("head_repository")
    require(type(repository) is dict and type(head_repository) is dict, "run_repository_shape")
    require(
        type(attempt_repository) is dict and type(attempt_head_repository) is dict,
        "attempt_repository_shape",
    )
    qualified_image.verify_run(run, revision)
    qualified_image.verify_run(attempt_run, revision)
    require(
        type(run.get("id")) is int
        and run["id"] == run_id
        and type(attempt) is int
        and attempt > 0
        and type(repository.get("id")) is int
        and repository["id"] > 0
        and head_repository.get("id") == repository["id"],
        "run_identity",
    )
    require(
        type(attempt_run.get("id")) is int
        and attempt_run["id"] == run_id
        and type(attempt_run.get("run_attempt")) is int
        and attempt_run["run_attempt"] == attempt
        and attempt_repository.get("id") == repository["id"]
        and attempt_head_repository.get("id") == repository["id"],
        "attempt_identity",
    )
    started = timestamp(attempt_run.get("run_started_at"))
    ended = timestamp(attempt_run.get("updated_at"))
    require(started < ended, "attempt_window")
    artifacts = listing.get("artifacts")
    require(
        type(listing.get("total_count")) is int
        and type(artifacts) is list
        and listing["total_count"] == len(artifacts)
        and len(artifacts) <= 100,
        "artifact_listing",
    )
    name = artifact_name(revision, run_id, attempt)
    matches = [item for item in artifacts if type(item) is dict and item.get("name") == name]
    require(len(matches) == 1, "artifact_unique_name")
    row = matches[0]
    source = row.get("workflow_run")
    digest = row.get("digest")
    size = row.get("size_in_bytes")
    require(
        type(row.get("id")) is int
        and row["id"] > 0
        and row.get("expired") is False
        and type(digest) is str
        and qualified_image.DIGEST.fullmatch(digest)
        and type(size) is int
        and 0 < size <= MAX_ZIP_SIZE
        and type(source) is dict
        and source.get("id") == run_id
        and source.get("head_sha") == revision
        and source.get("head_branch") == "main"
        and source.get("repository_id") == repository["id"]
        and source.get("head_repository_id") == repository["id"],
        "artifact_identity",
    )
    created = timestamp(row.get("created_at"))
    require(started < created <= ended, "artifact_attempt_window")
    return {
        "schema": SCHEMA,
        "repository": qualified_image.REPOSITORY,
        "revision": revision,
        "run_id": run_id,
        "run_attempt": attempt,
        "artifact_id": row["id"],
        "artifact_name": name,
        "artifact_digest": digest,
        "artifact_size": size,
    }


def read_selection(path, run, attempt_run, listing, *, revision, run_id):
    value = strict_json_file(path, MAX_SELECTION_SIZE)
    require(
        value == select(run, attempt_run, listing, revision=revision, run_id=run_id),
        "selection_changed",
    )
    return value


def _zip_header(stream):
    stream.seek(-22, os.SEEK_END)
    raw = stream.read(22)
    require(len(raw) == 22, "zip_eocd")
    signature, disk, first_disk, disk_count, count, directory_bytes, _, comment = struct.unpack(
        "<IHHHHIIH", raw
    )
    require(
        signature == 0x06054B50
        and disk == first_disk == 0
        and disk_count == count == len(FILES)
        and 0 < directory_bytes <= MAX_CENTRAL_DIRECTORY
        and comment == 0,
        "zip_directory",
    )
    stream.seek(0)


def extract(zip_path, selection, destination):
    require(type(selection) is dict and selection.get("schema") == SCHEMA, "selection_schema")
    zip_path, destination = Path(zip_path), Path(destination)
    require(zip_path.is_file() and not zip_path.is_symlink(), "zip_file")
    require(not destination.exists() and not destination.is_symlink(), "destination_exists")
    parent = destination.parent
    require(parent.is_dir() and not parent.is_symlink(), "destination_parent")
    if os.name == "posix":
        info = parent.stat()
        require(
            info.st_uid == os.geteuid()
            and info.st_gid == os.getegid()
            and stat.S_IMODE(info.st_mode) == 0o700,
            "destination_parent_private",
        )
    before = zip_path.stat()
    require(
        stat.S_ISREG(before.st_mode)
        and before.st_nlink == 1
        and before.st_size == selection.get("artifact_size")
        and 0 < before.st_size <= MAX_ZIP_SIZE,
        "zip_size",
    )
    digest = hashlib.sha256()
    with zip_path.open("rb") as stream:
        while chunk := stream.read(1024**2):
            digest.update(chunk)
        require(
            "sha256:" + digest.hexdigest() == selection.get("artifact_digest"),
            "zip_digest",
        )
        _zip_header(stream)
        with zipfile.ZipFile(stream) as archive:
            members = archive.infolist()
            require(len(members) == len(FILES), "zip_members")
            require({item.filename for item in members} == FILES, "zip_names")
            for item in members:
                file_type = stat.S_IFMT(item.external_attr >> 16)
                limit = (
                    qualified_image.MAX_ARCHIVE_SIZE
                    if item.filename == qualified_image.ARCHIVE
                    else 8192
                )
                require(
                    not item.is_dir()
                    and not item.flag_bits & 1
                    and file_type in (0, stat.S_IFREG)
                    and item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                    and 0 < item.file_size <= limit
                    and 0 <= item.compress_size <= MAX_ZIP_SIZE,
                    "zip_member_type_size",
                )
            destination.mkdir(mode=0o700)
            for item in members:
                target = destination / item.filename
                size = 0
                with archive.open(item, "r") as source, target.open("xb") as output:
                    while chunk := source.read(1024**2):
                        size += len(chunk)
                        require(size <= item.file_size, "zip_member_growth")
                        output.write(chunk)
                require(size == item.file_size, "zip_member_size")
        after = zip_path.stat()
        opened = os.fstat(stream.fileno())
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns")
        if os.name == "posix":
            fields += ("st_ctime_ns",)
        require(
            tuple(getattr(before, field) for field in fields)
            == tuple(getattr(after, field) for field in fields)
            == tuple(getattr(opened, field) for field in fields),
            "zip_changed",
        )
    return {"artifact_id": selection["artifact_id"], "zip_sha256": digest.hexdigest()}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("operation", choices=("select", "extract", "verify"))
    parser.add_argument("--run", required=True, type=Path)
    parser.add_argument("--attempt-run", required=True, type=Path)
    parser.add_argument("--artifacts", required=True, type=Path)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--selection", required=True, type=Path)
    parser.add_argument("--zip", type=Path)
    parser.add_argument("--destination", type=Path)
    args = parser.parse_args(argv)
    try:
        require(re.fullmatch(r"[1-9][0-9]{0,19}", args.run_id) is not None, "run_id")
        run_id = int(args.run_id)
        run = strict_json_file(args.run, MAX_RUN_SIZE)
        attempt_run = strict_json_file(args.attempt_run, MAX_RUN_SIZE)
        listing = strict_json_file(args.artifacts, MAX_LISTING_SIZE)
        if args.operation == "select":
            require(args.zip is None and args.destination is None, "select_arguments")
            value = select(run, attempt_run, listing, revision=args.revision, run_id=run_id)
            with args.selection.open("x", encoding="utf-8") as output:
                json.dump(value, output, sort_keys=True)
                output.write("\n")
            print(value["artifact_id"])
        else:
            require(
                (args.zip is None and args.destination is None)
                if args.operation == "verify"
                else (args.zip is not None and args.destination is not None),
                "verification_arguments",
            )
            value = read_selection(
                args.selection, run, attempt_run, listing, revision=args.revision, run_id=run_id
            )
            if args.operation == "verify":
                print(value["artifact_id"])
            else:
                print(json.dumps(extract(args.zip, value, args.destination), sort_keys=True))
    except (ValueError, EOFError, RuntimeError, OSError, zipfile.BadZipFile, struct.error):
        print("Qualified artifact verification refused.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
