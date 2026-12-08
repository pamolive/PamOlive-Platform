"""Small build helpers; no command is run at import time."""

import hashlib
import json
import os
import stat
from pathlib import Path

import bounded_io

HERE = Path(__file__).resolve().parent
ENV = {
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "LANG": "C",
    "LC_ALL": "C",
    "HOME": "/nonexistent",
    "DEB_BUILD_OPTIONS": "parallel=1",
    "MAKEFLAGS": "-j1",
}


def need(value, code):
    if not value:
        raise ValueError(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path, cap):
    return bounded_io.read_regular(Path(path), cap)


def write_new(path, raw, mode=0o600):
    path = Path(path)
    with path.open("xb") as stream:
        need(stream.write(raw) == len(raw), "short_write")
        stream.flush()
        os.fsync(stream.fileno())
    path.chmod(mode)


def record(path, value):
    write_new(path, (json.dumps(value, sort_keys=True, indent=2) + "\n").encode())


def _local_metadata(root_info, parent_infos, tool_info, owner):
    """Allow only this UID's executable beneath a private output root."""
    need(stat.S_ISDIR(root_info.st_mode) and root_info.st_uid == owner
         and root_info.st_mode & 0o077 == 0, "local_tool_root_not_private")
    for info in parent_infos:
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == owner
             and info.st_mode & 0o022 == 0, "local_tool_parent_unsafe")
    need(stat.S_ISREG(tool_info.st_mode) and tool_info.st_uid == owner
         and tool_info.st_nlink == 1 and tool_info.st_mode & 0o100 != 0
         and tool_info.st_mode & 0o6022 == 0 and 0 < tool_info.st_size <= 64 * 1024**2,
         "local_tool_identity")


def _local_tool_identity(tool, root):
    """Pin a private tool; the isolated build assumes no concurrent same-UID writer."""
    tool, root = Path(tool), Path(root)
    need(tool.is_absolute() and root.is_absolute()
         and ".." not in tool.parts and ".." not in root.parts,
         "local_tool_absolute_path")
    need(tool != root and root in tool.parents, "local_tool_outside_root")
    chain = []
    current = tool.parent
    while current != root:
        need(not current.is_symlink(), "local_tool_parent_symlink")
        chain.append(current.lstat())
        current = current.parent
    need(not root.is_symlink() and not tool.is_symlink(), "local_tool_symlink")
    root_info, tool_info = root.lstat(), tool.lstat()
    _local_metadata(root_info, chain, tool_info, os.getuid())
    need(tool.resolve(strict=True) == tool and root.resolve(strict=True) == root,
         "local_tool_resolved_path")
    directories = tuple((row.st_dev, row.st_ino, row.st_mode, row.st_uid)
                        for row in (root_info, *chain))
    executable = (tool_info.st_dev, tool_info.st_ino, tool_info.st_mode,
                  tool_info.st_uid, tool_info.st_size, tool_info.st_mtime_ns)
    return directories, executable


def _read_local_tool(tool):
    """Use a no-follow descriptor for opt-in executables only."""
    tool = Path(tool)
    before = tool.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
         and not tool.is_symlink() and 0 < before.st_size <= 64 * 1024**2,
         "local_tool_read_identity")
    fd = os.open(tool, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        need((opened.st_dev, opened.st_ino, opened.st_size, opened.st_mode) ==
             (before.st_dev, before.st_ino, before.st_size, before.st_mode),
             "local_tool_read_changed")
        raw = stream.read(64 * 1024**2 + 1)
        after = os.fstat(stream.fileno())
    need(len(raw) == before.st_size and
         (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) ==
         (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns),
         "local_tool_read_changed")
    return raw


def command(args, cwd, log, seconds=60, cap=2 * 1024**2, env=None,
            local_executable_root=None, local_executable_path=None):
    """Owned Linux session, bounded pipes and five seconds reserved for cleanup."""
    need(os.name == "posix" and Path(args[0]).is_absolute(), "linux_absolute_command")
    if local_executable_root is None:
        need(local_executable_path is None, "local_tool_incomplete_opt_in")
        info = Path(args[0]).stat()
        need(stat.S_ISREG(info.st_mode) and info.st_uid == 0, "tool_owner")
        local_identity = None
    else:
        need(local_executable_path is not None
             and Path(args[0]) == Path(local_executable_path), "local_tool_unexpected_path")
        local_identity = _local_tool_identity(args[0], local_executable_root)
    log = Path(log)
    log.mkdir(mode=0o700)
    tool = Path(args[0]).resolve(strict=True)
    tool_hash = sha(read(tool, 64 * 1024**2) if local_identity is None
                    else _read_local_tool(tool))
    record(
        log / "intent.json",
        {"state": "PENDING", "argv": args, "tool_target": str(tool), "tool_sha256": tool_hash},
    )
    try:
        result = bounded_io.run_capped(
            args,
            cwd=str(cwd),
            env=ENV if env is None else env,
            timeout=seconds + 5,
            work_timeout=seconds,
            stdout_cap=cap,
            stderr_cap=cap,
            total_cap=2 * cap,
            owned_session=True,
            on_spawn=lambda pid: record(log / "pid.json", {"pid": pid}),
        )
        write_new(log / "stdout", result.stdout)
        write_new(log / "stderr", result.stderr)
        record(log / "result.json", result.facts())
        need(result.ok, "child_failed_or_unknown")
        need(
            Path(args[0]).resolve(strict=True) == tool
            and (local_identity is None or
                 _local_tool_identity(args[0], local_executable_root) == local_identity)
            and sha(read(tool, 64 * 1024**2) if local_identity is None
                    else _read_local_tool(tool)) == tool_hash,
            "tool_changed",
        )
    except BaseException:
        record(log / "unknown.json", {"state": "UNKNOWN"})
        raise
    return result.stdout


def material_rows():
    value = json.loads((HERE / "materials.json").read_text())
    need(value["schema"] == "pamolive.expat4.materials/1", "manifest_schema")
    rows = value["files"]
    need(len(rows) == 10 and len({r["name"] for r in rows}) == 10, "manifest_count")
    return rows


def check_materials(folder):
    for row in material_rows():
        material(folder, row["name"])


def material(folder, name):
    rows = [row for row in material_rows() if row["name"] == name]
    need(len(rows) == 1, "material_name")
    row = rows[0]
    raw = read(Path(folder) / name, row["bytes"])
    need(len(raw) == row["bytes"] and sha(raw) == row["sha256"], "material_bytes")
    return raw
