"""Fake-IO release-path guards; no host filesystem, native code or child runs."""

import io
import stat
import unittest
from types import SimpleNamespace
from unittest import mock

import bounded_io
import build_debian
import common


class ReachedAuthentication(Exception):
    pass


class ReleasePathTests(unittest.TestCase):
    def filesystem(self, content, mode):
        trace = []
        row = SimpleNamespace(
            st_mode=mode,
            st_nlink=1,
            st_size=len(content),
            st_dev=10,
            st_ino=20,
            st_file_attributes=0,
        )

        class Stream(io.BytesIO):
            def fileno(self):
                return 123

        class File:
            def __init__(self, path):
                self.path = str(path)

            def lstat(self):
                trace.append(("lstat", self.path))
                return row

            def is_symlink(self):
                return stat.S_ISLNK(row.st_mode)

            def open(self, operation):
                trace.append(("open", self.path))
                self_outer.assertEqual(operation, "rb")
                return Stream(content)

        def fstat(fd):
            self.assertEqual(fd, 123)
            trace.append(("fstat", fd))
            return row

        self_outer = self
        return File, SimpleNamespace(fstat=fstat), trace

    def test_old_facade_symlink_is_refused_before_open(self):
        File, fake_os, trace = self.filesystem(b"VERSION_CODENAME=trixie\n", stat.S_IFLNK | 0o777)
        with (
            mock.patch.object(common, "Path", lambda p: p),
            mock.patch.object(bounded_io, "Path", File),
            mock.patch.object(bounded_io, "os", fake_os),
        ):
            with self.assertRaisesRegex(ValueError, "regular file type/size budget"):
                common.read("/etc/os-release", 32768)
        self.assertEqual(trace, [("lstat", "/etc/os-release")])

    def test_vendor_path_regular_trixie_guard_precedes_authentication(self):
        for content, mode, allowed in (
            (b"NAME=Debian\nVERSION_CODENAME=trixie\n", stat.S_IFREG | 0o644, True),
            (b"NAME=Debian\nVERSION_CODENAME=bookworm\n", stat.S_IFREG | 0o644, False),
            (b"VERSION_CODENAME=trixie\n", stat.S_IFLNK | 0o777, False),
            (b"VERSION_CODENAME=trixie\n", stat.S_IFDIR | 0o755, False),
        ):
            with self.subTest(mode=mode, content=content):
                File, fake_os, trace = self.filesystem(content, mode)

                class Work:
                    def __init__(self, value):
                        self.value = str(value)

                    def resolve(self):
                        return self

                    def absolute(self):
                        return self

                    def __eq__(self, other):
                        return isinstance(other, Work) and self.value == other.value

                    def exists(self):
                        return False

                    def __truediv__(self, name):
                        return Work(self.value + "/" + name)

                    def mkdir(self, **kwargs):
                        trace.append(("mkdir", self.value))

                    def is_symlink(self):
                        return False

                    def lstat(self):
                        return SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=0)

                    def iterdir(self):
                        return iter(())

                def authentication(materials, work):
                    trace.append(("authenticate", work.value))
                    raise ReachedAuthentication()

                with (
                    mock.patch.object(build_debian, "Path", Work),
                    mock.patch.object(build_debian, "os", SimpleNamespace(geteuid=lambda: 0)),
                    mock.patch.object(common, "Path", lambda p: p),
                    mock.patch.object(bounded_io, "Path", File),
                    mock.patch.object(bounded_io, "os", fake_os),
                    mock.patch.object(build_debian, "authenticate", authentication),
                    mock.patch.object(build_debian, "command") as command,
                ):
                    expected = ReachedAuthentication if allowed else ValueError
                    with self.assertRaises(expected):
                        build_debian.main("/materials", "/new-output")
                    command.assert_not_called()
                paths = [value for operation, value in trace if operation in {"lstat", "open"}]
                self.assertTrue(paths)
                self.assertEqual(set(paths), {"/usr/lib/os-release"})
                if allowed:
                    self.assertEqual(
                        trace[-2:],
                        [
                            ("mkdir", "/new-output"),
                            ("authenticate", "/new-output/authentication"),
                        ],
                    )
                else:
                    self.assertFalse(any(op in {"mkdir", "authenticate"} for op, value in trace))
                    if not stat.S_ISREG(mode):
                        self.assertEqual(trace, [("lstat", "/usr/lib/os-release")])


class OutputMountTests(unittest.TestCase):
    def fake_path(self, *, exists=True, symlink=False, mode=0o700,
                  owner=1001, entries=(), mount_flags="rw,nosuid,nodev"):
        class Fake:
            def __init__(self, value):
                self.value = str(value)

            def __str__(self):
                return self.value

            def is_symlink(self):
                return symlink

            def resolve(self):
                return self

            def absolute(self):
                return self

            def __eq__(self, other):
                return isinstance(other, Fake) and self.value == other.value

            def exists(self):
                return exists

            def mkdir(self, **kwargs):
                return None

            def lstat(self):
                if self.value == "/tmp":
                    return SimpleNamespace(st_mode=stat.S_IFDIR | 0o1777, st_uid=0)
                return SimpleNamespace(st_mode=stat.S_IFDIR | mode, st_uid=owner)

            def iterdir(self):
                return iter(entries)

            def open(self, operation):
                self_outer.assertEqual(self.value, "/proc/self/mountinfo")
                self_outer.assertEqual(operation, "rb")
                return io.BytesIO((
                    f"37 25 0:32 / /expat-packages {mount_flags} - tmpfs tmpfs rw,size=2147483648\n"
                    "38 25 0:33 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw,size=67108864\n"
                ).encode())

        self_outer = self
        return Fake

    def test_historical_call_refuses_existing_or_symlink_output(self):
        for kwargs in ({"exists": True}, {"exists": False, "symlink": True},
                       {"exists": False, "mode": 0o755}):
            with self.subTest(kwargs=kwargs), mock.patch.object(
                build_debian, "Path", self.fake_path(**kwargs)
            ), self.assertRaises(ValueError):
                build_debian.prepare_output("/expat-packages", 1001)

    def test_pre_mounted_output_requires_private_exact_exec_tmpfs(self):
        fake_os = SimpleNamespace(
            ST_NOEXEC=1, ST_NOSUID=2, ST_NODEV=4,
            statvfs=lambda path: SimpleNamespace(
                f_flag=6, f_blocks=16384 if str(path) == "/tmp" else 524288,
                f_frsize=4096,
            ),
        )
        with mock.patch.object(build_debian, "Path", self.fake_path()), mock.patch.object(
            build_debian, "os", fake_os
        ):
            self.assertEqual(build_debian.prepare_output(
                "/expat-packages", 1001, pre_mounted=True
            ).value, "/expat-packages")
        for kwargs in ({"exists": False}, {"mode": 0o755}, {"owner": 0},
                       {"entries": ("old",)},
                       {"mount_flags": "rw,nodev,noexec"}):
            with self.subTest(kwargs=kwargs), mock.patch.object(
                build_debian, "Path", self.fake_path(**kwargs)
            ), mock.patch.object(build_debian, "os", fake_os), self.assertRaises(ValueError):
                build_debian.prepare_output("/expat-packages", 1001, pre_mounted=True)
        noexec_os = SimpleNamespace(
            ST_NOEXEC=1, ST_NOSUID=2, ST_NODEV=4,
            statvfs=lambda path: SimpleNamespace(
                f_flag=7, f_blocks=16384 if str(path) == "/tmp" else 524288,
                f_frsize=4096,
            ),
        )
        with mock.patch.object(build_debian, "Path", self.fake_path()), mock.patch.object(
            build_debian, "os", noexec_os
        ), self.assertRaisesRegex(ValueError, "private_mount_budget_flags"):
            build_debian.prepare_output("/expat-packages", 1001, pre_mounted=True)
        scratch_noexec = SimpleNamespace(
            ST_NOEXEC=1, ST_NOSUID=2, ST_NODEV=4,
            statvfs=lambda path: SimpleNamespace(
                f_flag=7 if str(path) == "/tmp" else 6,
                f_blocks=16384 if str(path) == "/tmp" else 524288,
                f_frsize=4096,
            ),
        )
        with mock.patch.object(build_debian, "Path", self.fake_path()), mock.patch.object(
            build_debian, "os", scratch_noexec
        ), self.assertRaisesRegex(ValueError, "private_mount_budget_flags"):
            build_debian.prepare_output("/expat-packages", 1001, pre_mounted=True)


if __name__ == "__main__":
    unittest.main()
