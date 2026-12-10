"""Freeze bounded public container outputs after acknowledged container removal.

The scratch directory is the *only* host path mounted read-write in the
container.  The controller directory and its receipts are never mounted.
This transport guard does not attest that container-generated content is true.
"""

import hashlib
import io
import json
import os
import stat
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from verify_package_export import (  # noqa: E402 -- isolated script bootstrap
    MAX_INNER,
    read_regular,
    require,
    verify_package_tar,
)

SMALL = 256 * 1024
AUTH_FILES = {"toolchain.txt": SMALL, "full-packages.txt": SMALL,
              "binaries.sha256": 4096}
INDEPENDENT_FILES = {**AUTH_FILES, "packages.tar": MAX_INNER,
                     "causal-probe.json": SMALL,
                     "causal-marked-DO-NOT-INSTALL.data": 1024**2,
                     "causal-libexpat.so": 2 * 1024**2,
                     "causal-libexpatw.so": 2 * 1024**2}
JOURNAL_DIRS = tuple(f"{name}-{action}" for name in ("debian", "expat", "python")
                     for action in ("import", "keys", "verify"))
JOURNAL_FILES = frozenset({"intent.json", "pid.json", "stdout", "stderr", "result.json"})
JOURNAL_ROOT = {
    "AUTHENTICATED.json": ("session/AUTHENTICATED.json", SMALL),
    "debian-cleartext": ("session/debian-cleartext", 32768),
    "pure.json": ("pure.json", SMALL),
    "python-config.json": ("python-config.json", SMALL),
}
JOURNAL_TOTAL = 8 * 1024**2


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def strict_json(raw):
    def pairs(items):
        value = {}
        for key, item in items:
            require(key not in value, "duplicate_status_key")
            value[key] = item
        return value

    def bad_number(_):
        raise ValueError("noninteger_status_number")

    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                      parse_float=bad_number, parse_constant=bad_number)


def directory(path):
    path = Path(path)
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and not path.is_symlink()
            and (os.name != "posix" or
                 info.st_uid == os.getuid() and info.st_mode & 0o077 == 0),
            "private_directory_identity")
    return path


def existing_regular(path, cap):
    """Absent is distinct from a link, directory or changing regular file."""
    try:
        path.lstat()
    except FileNotFoundError:
        return None
    return read_regular(path, cap)


def journal_regular(path, cap):
    try:
        before = path.lstat()
    except FileNotFoundError:
        return None
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and not path.is_symlink() and 0 <= before.st_size <= cap,
            "journal_file_identity")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        require((opened.st_dev, opened.st_ino, opened.st_size, opened.st_mode) ==
                (before.st_dev, before.st_ino, before.st_size, before.st_mode),
                "journal_file_changed")
        raw = stream.read(cap + 1)
        after = os.fstat(stream.fileno())
    require(len(raw) == before.st_size and len(raw) <= cap and
            (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) ==
            (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns),
            "journal_file_changed")
    return raw


def new_file(path, raw):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def journal_archive(scratch):
    rows = {}
    for name, (source, cap) in JOURNAL_ROOT.items():
        body = journal_regular(scratch / source, cap)
        if body is not None:
            rows[name] = body
    for folder in JOURNAL_DIRS:
        path = scratch / "session" / folder
        try:
            directory(path)
        except FileNotFoundError:
            continue
        for name in JOURNAL_FILES:
            body = journal_regular(path / name, 2 * 1024**2)
            if body is not None:
                rows[f"{folder}/{name}"] = body
    require(sum(map(len, rows.values())) <= JOURNAL_TOTAL, "journal_total_budget")
    expected = set(JOURNAL_ROOT) | {
        f"{folder}/{name}" for folder in JOURNAL_DIRS for name in JOURNAL_FILES
    }
    require(set(rows) == expected, "missing_authentication_journals")
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, body in sorted(rows.items()):
            item = tarfile.TarInfo(name)
            item.size = len(body)
            item.mode = 0o600
            item.uid = item.gid = item.mtime = 0
            archive.addfile(item, io.BytesIO(body))
    raw = output.getvalue()
    require(len(raw) <= JOURNAL_TOTAL, "journal_tar_budget")
    return raw


def freeze(mode, scratch_path, controller_path):
    require(mode in {"authentication", "independent"}, "freeze_mode")
    scratch, controller = directory(scratch_path), directory(controller_path)
    require(scratch != controller and scratch.resolve() != controller.resolve()
            and controller not in scratch.parents and scratch not in controller.parents,
            "separate_authority_directories")
    cleanup_name = "authentication-cleanup.json" if mode == "authentication" else "cleanup.json"
    cleanup = strict_json(read_regular(controller / cleanup_name, SMALL))
    require(type(cleanup) is dict and set(cleanup) == {
        "schema", "state", "oom_killed", "child_exit",
        "running_before_cleanup", "product_qualified",
    } and cleanup.get("state") == "REMOVED_ACKNOWLEDGED_CID"
            and cleanup.get("schema") == f"pamolive.expat-{mode}-cleanup/1"
            and cleanup.get("product_qualified") is False
            and type(cleanup.get("oom_killed")) is bool
            and type(cleanup.get("child_exit")) is int
            and type(cleanup.get("running_before_cleanup")) is bool,
            "container_not_acknowledged_removed")
    status_name = "authentication-status.json" if mode == "authentication" else "build-status.json"
    status = strict_json(read_regular(controller / status_name, SMALL))
    if mode == "authentication":
        require(type(status) is dict and set(status) == {
            "frontend_exit", "product_qualified",
        } and status.get("product_qualified") is False,
                "authentication_status_schema")
    else:
        log = journal_regular(controller / "independent.log", 8 * 1024**2)
        require(type(status) is dict and set(status) == {
            "schema", "build_succeeded", "frontend_exit", "log_bytes",
            "log_over_budget", "product_qualified",
        } and status.get("schema") == "pamolive.expat-independent-build-status/1"
                and status.get("build_succeeded") is True
                and status.get("log_over_budget") is False
                and status.get("product_qualified") is False
                and log is not None and len(log) > 0
                and status.get("log_bytes") == len(log),
                "independent_status_schema")
    exit_code = status.get("frontend_exit")
    require(type(exit_code) is int and exit_code >= 0, "frontend_exit_unknown")
    healthy_cleanup = (cleanup["oom_killed"] is False
                       and cleanup["child_exit"] == 0
                       and cleanup["running_before_cleanup"] is False)
    require(exit_code == 0 and healthy_cleanup, "container_frontend_or_child_failed")
    files = AUTH_FILES if mode == "authentication" else INDEPENDENT_FILES
    frozen = {}
    for name, cap in files.items():
        body = existing_regular(scratch / name, cap)
        require(body is not None, "missing_success_output")
        frozen[name] = body
    if mode == "authentication":
        session = scratch / "session"
        try:
            directory(session)
        except FileNotFoundError:
            raise ValueError("missing_success_session") from None
        else:
            frozen["authentication-journals.tar"] = journal_archive(scratch)
        require((scratch / "session" / "AUTHENTICATED.json").is_file(),
                "missing_authentication_receipt")
    elif "packages.tar" in frozen:
        verify_package_tar(frozen["packages.tar"])
    require(len(frozen) == len(files) + (mode == "authentication"),
            "incomplete_success_snapshot")
    for name in frozen:
        require(not (controller / name).exists() and not (controller / name).is_symlink(),
                "snapshot_target_exists")
    for name, body in frozen.items():
        new_file(controller / name, body)
    receipt = {
        "schema": "pamolive.expat-container-snapshot/1", "mode": mode,
        "state": "FROZEN_AFTER_ACKNOWLEDGED_REMOVAL", "frontend_exit": exit_code,
        "files": {name: {"bytes": len(body), "sha256": sha(body)}
                  for name, body in sorted(frozen.items())},
        "product_qualified": False,
    }
    new_file(controller / ("authentication-snapshot.json" if mode == "authentication"
                           else "snapshot.json"),
             (json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n").encode())
    return receipt


if __name__ == "__main__":
    require(len(sys.argv) == 4, "usage_mode_scratch_controller")
    freeze(sys.argv[1], sys.argv[2], sys.argv[3])
