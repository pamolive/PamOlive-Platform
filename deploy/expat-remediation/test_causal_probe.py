"""Synthetic negative controls for the disposable Expat build probe."""

import io
import lzma
import os
import struct
import tarfile
import tempfile
import threading
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest import mock

import causal_probe as probe


def environment():
    return {
        "GITHUB_SHA": "a" * 40, "GITHUB_RUN_ID": "123",
        "GITHUB_RUN_ATTEMPT": "2", "GITHUB_JOB": "expat4-independent",
        "GITHUB_REF": "refs/heads/agent/expat-causal-proof-20261209",
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_REPOSITORY": "pamolive/PamOlive-Platform",
    }


def tar_payload(rows):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:") as archive:
        for name, body in rows:
            item = tarfile.TarInfo("./usr/lib/x86_64-linux-gnu/" + name)
            item.size = len(body)
            archive.addfile(item, io.BytesIO(body))
    return output.getvalue()


def ar_member(name, body):
    header = (f"{name}/".ljust(16) + "0".ljust(12) + "0".ljust(6)
              + "0".ljust(6) + "100644".ljust(8)
              + str(len(body)).ljust(10) + "`\n").encode("ascii")
    assert len(header) == 60
    return header + body + (b"\n" if len(body) % 2 else b"")


def synthetic_deb(rows):
    return (b"!<arch>\n" + ar_member("debian-binary", b"2.0\n")
            + ar_member("control.tar.xz", lzma.compress(b"control"))
            + ar_member("data.tar.xz", lzma.compress(tar_payload(rows))))


def synthetic_elf(tokens=None, *, loaded=True, tables_loaded=True):
    """Minimal ELF64 DYN with two global OBJECT symbols in a readable PT_LOAD."""
    tokens = {} if tokens is None else tokens
    raw = bytearray(1024)
    ident = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    struct.pack_into("<16sHHIQQQIHHHHHH", raw, 0, ident, 3, 62, 1,
                     0, 64, 768, 0, 64, 56, 2 if loaded else 3, 64, 4, 0)
    struct.pack_into("<IIQQQQQQ", raw, 64, 1, 4, 0, 0x400000, 0,
                     700 if loaded else 250, 700 if loaded else 250, 4096)
    if not loaded:
        struct.pack_into("<IIQQQQQQ", raw, 120, 1, 4,
                         400, 0x400190, 0, 300, 300, 4096)
    dynamic_program = 120 if loaded else 176
    struct.pack_into("<IIQQQQQQ", raw, dynamic_program, 2, 4,
                     600, 0x400258, 0, 80, 80, 8)
    data = b"".join(token + b"\0" for token in tokens.values())
    raw[256:256 + len(data)] = data
    names = b"\0"
    offsets = {}
    for name in tokens:
        offsets[name] = len(names)
        names += f"pamolive_expat_causal_{name}".encode() + b"\0"
    raw[400:400 + len(names)] = names
    for index, (tag, value) in enumerate(((5, 0x400190), (6, 0x400200),
                                          (10, len(names)), (11, 24), (0, 0))):
        struct.pack_into("<qQ", raw, 600 + index * 16, tag, value)
    struct.pack_into("<IIQQQQIIQQ", raw, 768 + 64, 0, 1, 2,
                     0x400100, 256, len(data), 0, 0, 1, 0)
    struct.pack_into("<IIQQQQIIQQ", raw, 768 + 128, 0, 3,
                     2 if tables_loaded else 0,
                     0x400190, 400, len(names), 0, 0, 1, 0)
    struct.pack_into("<IIQQQQIIQQ", raw, 768 + 192, 0, 11,
                     2 if tables_loaded else 0,
                     0x400200, 512, 24 * (len(tokens) + 1), 2, 0, 8, 24)
    cursor = 256
    for index, (name, token) in enumerate(tokens.items(), 1):
        struct.pack_into("<IBBHQQ", raw, 512 + index * 24,
                         offsets[name], 0x11, 0, 1,
                         0x400000 + cursor, len(token) + 1)
        cursor += len(token) + 1
    return bytes(raw)


class FakeDpkg:
    def __init__(self, raw):
        self.stdout = io.BytesIO(raw)

    def wait(self, timeout):
        return 0

    def poll(self):
        return 0


class BlockedDpkg:
    def __init__(self):
        self.released = threading.Event()
        self.stdout = self

    def read(self, _maximum):
        self.released.wait(5)
        return b""

    def poll(self):
        return None if not self.released.is_set() else -9

    def kill(self):
        self.released.set()

    def wait(self, timeout):
        self.released.wait(timeout)
        return -9

    def close(self):
        pass


class UnkillablePipeDpkg(BlockedDpkg):
    def __init__(self):
        super().__init__()
        self.killed = False
        self.closed = False

    def read(self, _maximum):
        self.released.wait(5)
        return b""

    def poll(self):
        return -9 if self.killed else None

    def kill(self):
        self.killed = True

    def wait(self, timeout):
        return -9

    def close(self):
        self.closed = True


class CausalProbeTests(unittest.TestCase):
    def test_only_dedicated_independent_job_and_event_are_allowed(self):
        valid = environment()
        self.assertEqual(probe.identity(valid), ("a" * 40, "123", "2"))
        for key, value in (
            ("GITHUB_JOB", "expat4-linux"),
            ("GITHUB_REF", "refs/heads/agent/unreviewed"),
            ("GITHUB_EVENT_NAME", "push"),
            ("GITHUB_RUN_ATTEMPT", "0"),
            ("GITHUB_REPOSITORY", "attacker/fork"),
        ):
            with self.subTest(key=key):
                changed = dict(valid, **{key: value})
                with self.assertRaisesRegex(ValueError, "causal_probe_ci_identity"):
                    probe.identity(changed)

    def test_final_source_postimage_is_required_before_marking(self):
        self.assertEqual({relative for relative, _ in probe.SOURCES.values()},
                         {"expat/lib/xmlparse.c", "expat/lib/xmltok.c"})
        raw = b"int example(void) { return 1; }\n"
        token = probe.marker("xmlparse", "a" * 40, "123", "2")
        changed = probe.instrument(raw, name="xmlparse",
                                   expected_sha=probe.sha(raw), token=token)
        self.assertIn(token, changed)
        self.assertIn(b"used,retain,visibility", changed)
        with self.assertRaisesRegex(ValueError, "causal_probe_source_postimage"):
            probe.instrument(raw + b"/* changed */\n", name="xmlparse",
                             expected_sha=probe.sha(raw), token=token)
        with self.assertRaisesRegex(ValueError, "causal_probe_source_postimage"):
            probe.instrument(raw, name="xmlparse", expected_sha=probe.sha(raw),
                             token=b"unreviewed-marker")

    def test_only_marked_elf_payloads_satisfy_differential(self):
        env = environment()
        tokens = {name: probe.marker(name, env["GITHUB_SHA"],
                                     env["GITHUB_RUN_ID"],
                                     env["GITHUB_RUN_ATTEMPT"])
                  for name in probe.SOURCES}
        original = {name: synthetic_elf() for name in probe.LIBRARIES}
        marked = {name: synthetic_elf(tokens) for name in probe.LIBRARIES}
        self.assertTrue(probe.check_differential(original, marked, tokens))
        for replacement in (
            dict(original),  # A changed .deb control/changelog is insufficient.
            {**marked, probe.LIBRARIES[0]: original[probe.LIBRARIES[0]]},
            {name: synthetic_elf({"xmlparse": tokens["xmlparse"]})
             for name in probe.LIBRARIES},
        ):
            with self.assertRaisesRegex(ValueError,
                                        "causal_probe_(elf_unchanged|marker_missing)"):
                probe.check_differential(original, replacement, tokens)
        poisoned = {**original, probe.LIBRARIES[0]:
                    original[probe.LIBRARIES[0]] + tokens["xmltok"]}
        with self.assertRaisesRegex(ValueError, "causal_probe_marker_in_clean_elf"):
            probe.check_differential(poisoned, marked, tokens)
        with self.assertRaisesRegex(ValueError, "causal_probe_marker_not_loaded"):
            probe.check_differential(original, {
                name: synthetic_elf(tokens, loaded=False) for name in probe.LIBRARIES
            }, tokens)
        with self.assertRaisesRegex(ValueError, "causal_probe_dynsym_bounds"):
            probe.check_differential(original, {
                name: synthetic_elf(tokens, tables_loaded=False)
                for name in probe.LIBRARIES
            }, tokens)
        with self.assertRaisesRegex(ValueError, "causal_probe_elf_format"):
            probe.check_differential(original, {
                name: b"\x7fELF" + b" ".join(tokens.values())
                for name in probe.LIBRARIES
            }, tokens)

    def test_dpkg_payload_rejects_missing_duplicate_and_truncated_elf(self):
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory) / "test.deb"
            package.write_bytes(b"!<arch>\nsynthetic")
            rows = [(name, b"\x7fELF" + name.encode()) for name in probe.LIBRARIES]

            def seal_context():
                if os.name == "posix":
                    return nullcontext()
                return mock.patch.object(probe, "sealed_package_fd",
                                         side_effect=lambda _raw: os.open(package, os.O_RDONLY))

            def read_tar(items):
                with mock.patch.object(probe.subprocess, "Popen",
                                       return_value=FakeDpkg(tar_payload(items))) as popen, \
                     seal_context():
                    result = probe.payload(package, package.read_bytes())
                    argv = popen.call_args.args[0]
                    descriptor = popen.call_args.kwargs["pass_fds"][0]
                    self.assertEqual(argv[-1], f"/proc/self/fd/{descriptor}")
                    return result

            self.assertEqual(set(read_tar(rows)), set(probe.LIBRARIES))
            for changed in (rows[:1], rows + rows[:1],
                            [(name, b"not-an-elf") for name in probe.LIBRARIES]):
                with self.assertRaises(ValueError):
                    read_tar(changed)
            package.write_bytes(synthetic_deb(rows))
            self.assertEqual(set(probe.package_payload_bytes(package.read_bytes())),
                             set(probe.LIBRARIES))
            original = package.read_bytes()

            def swapped(*_args, **_kwargs):
                package.write_bytes(original + b"changed")
                return FakeDpkg(tar_payload(rows))

            with mock.patch.object(probe.subprocess, "Popen", side_effect=swapped), \
                 seal_context():
                with self.assertRaisesRegex(ValueError, "causal_probe_package_changed"):
                    probe.payload(package, original)
            if os.name == "posix":
                package.write_bytes(original)
                replaced = package.with_suffix(".old")

                def swapped_inode(*_args, **_kwargs):
                    package.rename(replaced)
                    package.write_bytes(original)
                    return FakeDpkg(tar_payload(rows))

                with mock.patch.object(probe.subprocess, "Popen",
                                       side_effect=swapped_inode), seal_context():
                    with self.assertRaisesRegex(ValueError,
                                                "causal_probe_package_changed"):
                        probe.payload(package, original)
            if os.name == "posix":
                descriptor = probe.sealed_package_fd(original)
                try:
                    with self.assertRaises(OSError):
                        os.write(descriptor, b"forbidden")
                finally:
                    os.close(descriptor)

    def test_dpkg_output_stall_is_bounded_and_child_is_killed(self):
        child = BlockedDpkg()
        with mock.patch.object(probe.subprocess, "Popen", return_value=child):
            with self.assertRaisesRegex(ValueError, "causal_probe_dpkg_timeout"):
                probe.dpkg_tar(7, seconds=0.01)
        self.assertTrue(child.released.is_set())

    def test_unreaped_pipe_does_not_block_on_close(self):
        child = UnkillablePipeDpkg()
        try:
            with mock.patch.object(probe.subprocess, "Popen", return_value=child):
                with self.assertRaisesRegex(ValueError, "causal_probe_dpkg_timeout"):
                    probe.dpkg_tar(7, seconds=0.01, cleanup_seconds=0.01)
            self.assertTrue(child.killed)
            self.assertFalse(child.closed)
        finally:
            child.released.set()

    def test_workflow_runs_probe_after_clean_export_and_uploads_only_receipt(self):
        workflow = (Path(__file__).resolve().parents[2]
                    / ".github/workflows/expat4-linux-qualification.yml").read_text()
        independent = workflow.split("  expat4-independent:", 1)[1].split(
            "  expat4-compare:", 1)[0]
        self.assertLess(independent.index("/opt/expat4/export_package_data.py"),
                        independent.index("/opt/expat4/causal_probe.py"))
        self.assertIn("/independent/causal-probe.json", independent)
        self.assertIn("${{ env.EVIDENCE }}/causal-probe.json", independent)
        self.assertIn("${{ env.EVIDENCE }}/causal-marked-DO-NOT-INSTALL.data",
                      independent)
        self.assertNotIn("${{ env.EVIDENCE }}/causal-probe-only", independent)
        self.assertNotIn("causal_probe.py", (Path(__file__).resolve().parents[2]
                         / "Dockerfile").read_text())


if __name__ == "__main__":
    unittest.main()
