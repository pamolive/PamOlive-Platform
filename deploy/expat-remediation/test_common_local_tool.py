"""Synthetic guards for the single opted-in private helper executable."""

import io
import os
import stat
import tempfile
import unittest
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from unittest import mock

import common


def node(kind, *, uid=1000, mode=0o700, links=1, inode=1):
    file_type = stat.S_IFDIR if kind == "directory" else (
        stat.S_IFLNK if kind == "symlink" else stat.S_IFREG
    )
    return SimpleNamespace(
        st_mode=file_type | mode, st_uid=uid, st_nlink=links,
        st_dev=1, st_ino=inode, st_size=128, st_mtime_ns=1,
        kind=kind,
    )


class FakePath:
    nodes = {}

    def __init__(self, value):
        self.value = str(value)

    def __str__(self):
        return self.value

    def __eq__(self, other):
        return self.value == str(other)

    def __hash__(self):
        return hash(self.value)

    def __truediv__(self, name):
        return FakePath(str(PurePosixPath(self.value) / name))

    @property
    def parent(self):
        return FakePath(str(PurePosixPath(self.value).parent))

    @property
    def parents(self):
        return tuple(FakePath(str(item)) for item in PurePosixPath(self.value).parents)

    @property
    def parts(self):
        return PurePosixPath(self.value).parts

    def is_absolute(self):
        return PurePosixPath(self.value).is_absolute()

    def lstat(self):
        return self.nodes[self.value]

    def stat(self):
        return self.lstat()

    def is_symlink(self):
        return self.nodes[self.value].kind == "symlink"

    def resolve(self, **_):
        return self if not self.is_symlink() else FakePath("/other/tool")

    def mkdir(self, **_):
        return None


class LocalToolTests(unittest.TestCase):
    ROOT = "/private-output"
    TOOL = "/private-output/wide-helper-selftest"

    def setUp(self):
        FakePath.nodes = {
            self.ROOT: node("directory", inode=1),
            self.TOOL: node("file", inode=2),
        }

    def identity(self, tool=TOOL, root=ROOT):
        with (mock.patch.object(common, "Path", FakePath),
              mock.patch.object(common, "os", SimpleNamespace(getuid=lambda: 1000))):
            return common._local_tool_identity(tool, root)

    def test_exact_private_regular_executable_accepted(self):
        self.assertEqual(len(self.identity()), 2)

    def test_journal_directory_mtime_change_is_not_executable_mutation(self):
        before = self.identity()
        FakePath.nodes[self.ROOT].st_mtime_ns = 2
        self.assertEqual(self.identity(), before)
        FakePath.nodes[self.ROOT].st_ino = 99
        self.assertNotEqual(self.identity(), before)

    def test_outside_root_or_traversal_refused(self):
        for tool in ("/other/tool", "/private-output/../other/tool"):
            with self.subTest(tool=tool), self.assertRaises(ValueError):
                self.identity(tool)

    def test_wrong_owner_link_mode_and_root_privacy_refused(self):
        cases = (
            node("file", uid=0), node("file", links=2),
            node("file", mode=0o600), node("file", mode=0o766),
            node("file", mode=0o4700), node("symlink"),
        )
        for altered in cases:
            FakePath.nodes[self.TOOL] = altered
            with self.subTest(altered=altered), self.assertRaises(ValueError):
                self.identity()
        FakePath.nodes[self.TOOL] = node("file")
        for altered in (node("directory", uid=0), node("directory", mode=0o755)):
            FakePath.nodes[self.ROOT] = altered
            with self.subTest(root=altered), self.assertRaises(ValueError):
                self.identity()

    def test_intermediate_symlink_or_writable_parent_refused(self):
        folder = self.ROOT + "/nested"
        tool = folder + "/wide-helper-selftest"
        FakePath.nodes[folder] = node("symlink", inode=3)
        FakePath.nodes[tool] = node("file", inode=4)
        with self.assertRaisesRegex(ValueError, "local_tool_parent_symlink"):
            self.identity(tool)
        FakePath.nodes[folder] = node("directory", mode=0o777, inode=3)
        with self.assertRaisesRegex(ValueError, "local_tool_parent_unsafe"):
            self.identity(tool)
        FakePath.nodes[self.ROOT] = node("symlink", inode=1)
        with self.assertRaisesRegex(ValueError, "local_tool_symlink"):
            self.identity()

    def test_local_reader_passes_nofollow_and_detects_fd_mutation(self):
        info = node("file", inode=2)
        info.st_size = 3
        FakePath.nodes[self.TOOL] = info
        flags_seen = []

        class Stream(io.BytesIO):
            def fileno(self):
                return 9

        fake_os = SimpleNamespace(
            O_RDONLY=0, O_NOFOLLOW=0x20000, O_CLOEXEC=0x80000,
            open=lambda _path, flags: flags_seen.append(flags) or 9,
            fdopen=lambda _fd, _mode: Stream(b"ELF"),
            fstat=lambda _fd: info,
        )
        with (mock.patch.object(common, "Path", FakePath),
              mock.patch.object(common, "os", fake_os)):
            self.assertEqual(common._read_local_tool(self.TOOL), b"ELF")
        self.assertTrue(flags_seen[0] & fake_os.O_NOFOLLOW)
        changed = node("file", inode=99)
        changed.st_size = 3
        fake_os.fstat = lambda _fd: changed
        with (mock.patch.object(common, "Path", FakePath),
              mock.patch.object(common, "os", fake_os),
              self.assertRaisesRegex(ValueError, "local_tool_read_changed")):
            common._read_local_tool(self.TOOL)

    def test_command_opt_in_detects_identity_mutation_and_root_default_rejects(self):
        logs = {}

        def record(path, value):
            logs[str(path)] = value

        def runner(_args, **kwargs):
            kwargs["on_spawn"](123)
            return SimpleNamespace(ok=True, stdout=b"safe", stderr=b"",
                                   facts=lambda: {"returncode": 0})

        with (
            mock.patch.object(common, "Path", FakePath),
            mock.patch.object(common, "os", SimpleNamespace(name="posix")),
            mock.patch.object(common, "record", record),
            mock.patch.object(common, "write_new", lambda *_: None),
            mock.patch.object(common, "_local_tool_identity", side_effect=[(1,), (2,)]),
            mock.patch.object(common, "_read_local_tool", return_value=b"ELF"),
            mock.patch.object(common.bounded_io, "run_capped", runner),
        ):
            with self.assertRaisesRegex(ValueError, "tool_changed"):
                common.command([self.TOOL], self.ROOT, "/journal",
                               local_executable_root=self.ROOT,
                               local_executable_path=self.TOOL)
        self.assertEqual(logs["/journal/unknown.json"], {"state": "UNKNOWN"})
        with (mock.patch.object(common, "Path", FakePath),
              mock.patch.object(common, "os", SimpleNamespace(name="posix"))):
            with self.assertRaisesRegex(ValueError, "tool_owner"):
                common.command([self.TOOL], self.ROOT, "/journal")

    def test_command_opt_in_detects_byte_mutation(self):
        with (
            mock.patch.object(common, "Path", FakePath),
            mock.patch.object(common, "os", SimpleNamespace(name="posix")),
            mock.patch.object(common, "record"),
            mock.patch.object(common, "write_new"),
            mock.patch.object(common, "_local_tool_identity", return_value=(1,)),
            mock.patch.object(common, "_read_local_tool", side_effect=[b"before", b"after"]),
            mock.patch.object(common.bounded_io, "run_capped", return_value=SimpleNamespace(
                ok=True, stdout=b"", stderr=b"", facts=lambda: {"returncode": 0},
            )),
            self.assertRaisesRegex(ValueError, "tool_changed"),
        ):
            common.command([self.TOOL], self.ROOT, "/journal",
                           local_executable_root=self.ROOT,
                           local_executable_path=self.TOOL)

    def test_different_executable_in_same_private_root_refused(self):
        other = self.ROOT + "/other-executable"
        FakePath.nodes[other] = node("file", inode=3)
        with (mock.patch.object(common, "Path", FakePath),
              mock.patch.object(common, "os", SimpleNamespace(name="posix")),
              self.assertRaisesRegex(ValueError, "local_tool_unexpected_path")):
            common.command([other], self.ROOT, "/journal",
                           local_executable_root=self.ROOT,
                           local_executable_path=self.TOOL)

    @unittest.skipUnless(os.name == "posix", "requires actual POSIX UID and executable mode")
    def test_real_private_directory_log_mtime_and_inode_replacement(self):
        """Use actual path/inode metadata; the fake runner never executes the ELF."""
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "private-output"
            output.mkdir(mode=0o700)
            tool = output / "wide-helper-selftest"
            tool.write_bytes(b"synthetic-ELF")
            tool.chmod(0o700)
            os.utime(output, ns=(1_000_000_000, 1_000_000_000))
            before_mtime = output.stat().st_mtime_ns
            before = common._local_tool_identity(tool, output)
            (output / "helper-run").mkdir(mode=0o700)
            self.assertNotEqual(output.stat().st_mtime_ns, before_mtime)
            self.assertEqual(common._local_tool_identity(tool, output), before)

            def replace_during_simulated_run(_args, **kwargs):
                replacement = output / "replacement-helper"
                replacement.write_bytes(b"synthetic-ELF")
                replacement.chmod(0o700)
                os.replace(replacement, tool)
                kwargs["on_spawn"](123)
                return SimpleNamespace(
                    ok=True, stdout=b"", stderr=b"",
                    facts=lambda: {"returncode": 0},
                )

            with (mock.patch.object(common.bounded_io, "run_capped",
                                    replace_during_simulated_run),
                  self.assertRaisesRegex(ValueError, "tool_changed")):
                common.command([str(tool)], output, output / "command-run",
                               local_executable_root=output,
                               local_executable_path=tool)
            self.assertNotEqual(common._local_tool_identity(tool, output), before)
            self.assertTrue((output / "command-run/unknown.json").is_file())
