"""Synthetic negative checks for GCC test result diagnostics."""

import gzip
import hashlib
import io
import lzma
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from qualification.gcc_102010 import analyze_test_results as analyzer

PREFIX = "./usr/share/doc/gcc-14-base/"


def ar_member(name: str, data: bytes) -> bytes:
    header = (f"{name + '/':<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(data):<10}`\n").encode("ascii")
    assert len(header) == 60
    return header + data + (b"\n" if len(data) % 2 else b"")


def package_bytes(
    *,
    summary=True,
    symlink=False,
    disabled=False,
    duplicate=False,
    test_text=b"PASS: ext/pb_ds/regression/priority_queues_erase_if.cc\nWARNING: synthetic\n",
) -> bytes:
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:xz") as tar:
        entries = [
            (
                PREFIX + "test/libstdc++.sum.xz",
                lzma.compress(test_text),
            )
        ]
        if duplicate:
            entries.append(entries[0])
        if summary:
            entries.append((PREFIX + "test-summary.gz", gzip.compress(b"GCC summary\n")))
        if disabled:
            entries.append((PREFIX + "test-run-disabled", b"disabled\n"))
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        if symlink:
            info = tarfile.TarInfo(PREFIX + "test/other.sum.xz")
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
            tar.addfile(info)
    return (
        b"!<arch>\n"
        + ar_member("debian-binary", b"2.0\n")
        + ar_member("control.tar.xz", b"control")
        + ar_member("data.tar.xz", stream.getvalue())
    )


class AnalyzerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.package = Path(self.temporary.name) / "results.deb"

    def inspect(self, data: bytes):
        self.package.write_bytes(data)
        return analyzer.inspect(self.package, hashlib.sha256(data).hexdigest())

    def test_valid_synthetic_regression_is_diagnostic_only(self):
        report = self.inspect(package_bytes())
        self.assertFalse(report["qualification"])
        self.assertTrue(report["regression_pass_line_observed"])
        self.assertEqual(report["suites"]["libstdc++"]["PASS"], 1)
        self.assertEqual(report["suites"]["libstdc++"]["WARNING"], 1)
        self.assertIn("gcc", report["missing_stock_suites"])

    def test_hash_mismatch_refused(self):
        data = package_bytes()
        self.package.write_bytes(data)
        with self.assertRaisesRegex(ValueError, "package_hash"):
            analyzer.inspect(self.package, "0" * 64)

    @unittest.skipUnless(hasattr(os, "O_NONBLOCK"), "POSIX nonblocking open required")
    def test_package_open_is_nonblocking_before_type_check(self):
        self.package.write_bytes(package_bytes())
        original_open = os.open
        flags_seen = []

        def capture_flags(path, flags):
            flags_seen.append(flags)
            return original_open(path, flags)

        with patch.object(analyzer.os, "open", side_effect=capture_flags):
            analyzer.read_package(self.package)
        self.assertTrue(flags_seen[0] & os.O_NONBLOCK)

    def test_unexpected_symlink_refused(self):
        with self.assertRaisesRegex(ValueError, "tar_symlink"):
            self.inspect(package_bytes(symlink=True))

    def test_disabled_or_missing_summary_refused(self):
        with self.assertRaisesRegex(ValueError, "test_run_disabled"):
            self.inspect(package_bytes(disabled=True))
        with self.assertRaisesRegex(ValueError, "test_summary_missing"):
            self.inspect(package_bytes(summary=False))

    def test_duplicate_suite_refused(self):
        with self.assertRaisesRegex(ValueError, "tar_path"):
            self.inspect(package_bytes(duplicate=True))

    def test_decompression_limit_refused(self):
        with patch.object(analyzer, "MAX_RESULTS_TEXT", 16):
            with self.assertRaisesRegex(ValueError, "decompressed_size"):
                self.inspect(package_bytes())

    def test_xz_dictionary_budget_refused(self):
        with patch.object(analyzer, "MAX_XZ_MEMORY", 1024):
            with self.assertRaisesRegex(ValueError, "xz_memlimit_or_corrupt"):
                self.inspect(package_bytes())

    def test_global_text_budget_refused(self):
        with patch.object(analyzer, "MAX_TOTAL_TEXT", 16):
            with self.assertRaisesRegex(ValueError, "text_total_size"):
                self.inspect(package_bytes())

    def test_global_adverse_and_regression_budgets_refused(self):
        cases = b"FAIL: a\nFAIL: b\n"
        with patch.object(analyzer, "MAX_TOTAL_ADVERSE", 1):
            with self.assertRaisesRegex(ValueError, "adverse_total"):
                self.inspect(package_bytes(test_text=cases))
        with patch.object(analyzer, "MAX_REGRESSION", 0):
            with self.assertRaisesRegex(ValueError, "regression_count"):
                self.inspect(package_bytes())


if __name__ == "__main__":
    unittest.main()
