"""Synthetic, offline checks for the ncurses infocmp backport."""

import io
import os
import shutil
import struct
import subprocess
import tarfile
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from deploy import ncurses_remediation


class NcursesRemediationTests(unittest.TestCase):
    def test_candidate_tar_requires_one_regular_executable_amd64_elf(self):
        elf = bytearray(64)
        elf[:6] = b"\x7fELF\x02\x01"
        struct.pack_into("<H", elf, 18, 62)
        with TemporaryDirectory() as directory:
            path = Path(directory) / "payload.tar"

            def write_tar(*, mode=0o755, kind=tarfile.REGTYPE, duplicate=False):
                with tarfile.open(path, "w") as archive:
                    for _ in range(2 if duplicate else 1):
                        member = tarfile.TarInfo("./usr/bin/infocmp")
                        member.type = kind
                        member.mode = mode
                        member.size = len(elf) if kind == tarfile.REGTYPE else 0
                        archive.addfile(
                            member, io.BytesIO(elf) if kind == tarfile.REGTYPE else None
                        )

            write_tar()
            self.assertEqual(
                ncurses_remediation.verify_infocmp_payload(path),
                ncurses_remediation.sha256(bytes(elf)),
            )
            for options in ({"mode": 0o644}, {"kind": tarfile.SYMTYPE}, {"duplicate": True}):
                write_tar(**options)
                with self.assertRaises(ValueError):
                    ncurses_remediation.verify_infocmp_payload(path)
            elf[18:20] = b"\x00\x00"
            write_tar()
            with self.assertRaises(ValueError):
                ncurses_remediation.verify_infocmp_payload(path)

    def test_candidate_workflow_is_non_promoting_and_bounded(self):
        root = Path(__file__).resolve().parents[1]
        workflow = (root / ".github/workflows/ncurses-infocmp-candidate.yml").read_text()
        self.assertIn("permissions:\n  contents: read", workflow)
        self.assertIn("persist-credentials: false", workflow)
        self.assertIn(
            "github.event.pull_request.head.repo.full_name == github.repository", workflow
        )
        self.assertIn("--network none --cpus=2 --memory=6g", workflow)
        self.assertIn("image_scan_passed': False", workflow)
        self.assertIn("authorizes_exception': False", workflow)
        receipt_step = workflow.index("- name: Record non-promoting evidence")
        diagnostic_step = workflow.index("- name: Preserve bounded synthetic failure diagnostics")
        artifact_step = workflow.index("- uses: actions/upload-artifact@")
        self.assertLess(receipt_step, diagnostic_step)
        self.assertLess(diagnostic_step, artifact_step)
        self.assertIn("if: always()\n        run: |\n          mkdir -p", workflow)
        self.assertEqual(workflow.count("set -o pipefail"), 2)
        self.assertIn("head -c 1048576", workflow)
        self.assertIn("[ ! -L \"$source\" ]", workflow)
        self.assertIn("asan-output.log", workflow)
        self.assertIn("build-output.log", workflow)
        self.assertIn("candidate_artifact': artifact_name", workflow)
        self.assertIn("candidate_size': len(candidate_bytes)", workflow)
        self.assertIn("candidate_sha256': hashlib.sha256(candidate_bytes).hexdigest()", workflow)
        self.assertIn("0 < candidate.stat().st_size <= 20 * 1024 * 1024", workflow)
        self.assertIn("(evidence.parent / artifact_name).write_bytes(candidate_bytes)", workflow)
        self.assertNotIn("docker push", workflow)

    def test_asan_reproduction_invokes_strict_report_verifier(self):
        root = Path(__file__).resolve().parents[1]
        asan = (root / "deploy/ncurses-remediation/test-asan.sh").read_text()
        self.assertIn('old_status=$?', asan)
        self.assertIn(
            'verify_old_asan_report(pathlib.Path(sys.argv[2]).read_bytes(), int(sys.argv[1]))',
            asan,
        )

    def test_shell_scaffolds_reject_unsafe_inputs_before_work(self):
        shell = shutil.which("sh")
        if shell is None and os.name == "nt":
            git_shell = Path(r"C:\Program Files\Git\bin\sh.exe")
            shell = str(git_shell) if git_shell.is_file() else None
        if shell is None:
            self.skipTest("POSIX shell unavailable")
        scripts = Path(__file__).resolve().parents[1] / "deploy" / "ncurses-remediation"
        build = scripts / "build-debian.sh"
        asan = scripts / "test-asan.sh"
        arguments = ["/missing-materials", "/new-workdir", "/missing", "/missing", "/missing"]
        environment = os.environ.copy()
        environment["DEB_BUILD_OPTIONS"] = "nocheck"
        rejected = subprocess.run(
            [shell, str(build), *arguments],
            env=environment,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        self.assertEqual(rejected.returncode, 2)
        self.assertIn("forbidden", rejected.stderr)
        rejected = subprocess.run(
            [shell, str(asan), "relative", "relative", "x", "x", "x"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        self.assertEqual(rejected.returncode, 2)
        self.assertIn("absolute paths", rejected.stderr)

    def test_pinned_material_rejects_changed_bytes(self):
        with TemporaryDirectory() as directory:
            path = Path(directory)
            material = path / "source.dsc"
            material.write_bytes(b"authentic")
            expected = ncurses_remediation.sha256(b"authentic")
            with patch.dict(
                ncurses_remediation.MATERIALS,
                {"source.dsc": (9, expected)},
                clear=True,
            ):
                self.assertEqual(
                    ncurses_remediation.verify_material_hashes(path),
                    {"source.dsc": expected},
                )
                material.write_bytes(b"counterfeit")
                with self.assertRaises(ValueError):
                    ncurses_remediation.verify_material_hashes(path)

    def test_signed_descriptor_requires_original_archive_signature(self):
        names = (
            "ncurses_6.5+20250216.orig.tar.gz",
            "ncurses_6.5+20250216.orig.tar.gz.asc",
            "ncurses_6.5+20250216-2.debian.tar.xz",
        )
        with TemporaryDirectory() as directory:
            descriptor = Path(directory) / "ncurses_6.5+20250216-2.dsc"
            lines = ["Source: ncurses", "Version: 6.5+20250216-2", "Checksums-Sha256:"]
            for name in names:
                size, digest = ncurses_remediation.MATERIALS[name]
                lines.append(f" {digest} {size} {name}")
            descriptor.write_text("\n".join(lines) + "\n", encoding="utf-8")
            ncurses_remediation.verify_dsc_checksums(Path(directory))
            descriptor.write_text(
                "\n".join(line for line in lines if not line.endswith(names[1])) + "\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "does not bind"):
                ncurses_remediation.verify_dsc_checksums(Path(directory))

    def test_adversarial_fixture_exceeds_old_stack_buffer(self):
        fixture = ncurses_remediation.adversarial_terminfo()
        self.assertIn(b"is1=\\E[0m", fixture)
        self.assertIn(b"sgr=\\E[", fixture)
        self.assertGreater(len(ncurses_remediation.adversarial_sgr()), 4096)
        self.assertLess(len(fixture), 8000)

    def test_old_asan_report_must_identify_exact_vulnerable_write(self):
        report = (
            b"==42==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x1\n"
            b"WRITE of size 6403 at 0x1 thread T0\n"
            b"    [32, 4128) 'buf2' (line 850)\n"
            b"SUMMARY: AddressSanitizer: stack-buffer-overflow (infocmp)\n"
            b"==42==ABORTING\n"
        )
        ncurses_remediation.verify_old_asan_report(report, 1)
        rejected = (
            (report, 0),
            (report, 124),
            (report, 125),
            (report, 126),
            (report, 127),
            (report.replace(b"WRITE", b"READ"), 1),
            (report.replace(b"6403", b"4096"), 1),
            (report.replace(b"buf2", b"buf3"), 1),
            (report.replace(b"line 850", b"line 851"), 1),
            (report.replace(b"4128", b"4127"), 1),
            (report.replace(b"SUMMARY:", b"DETAIL:"), 1),
            (report.replace(b"ABORTING", b"COMPLETE"), 1),
        )
        for candidate, status in rejected:
            with self.subTest(candidate=candidate[:60], status=status):
                with self.assertRaises(ValueError):
                    ncurses_remediation.verify_old_asan_report(candidate, status)

    def test_exact_upstream_change_is_applied(self):
        source = b"""static void
analyze_string(const char *name, const char *cap, TERMTYPE2 *tp)
{
    char buf2[MAX_TERMINFO_LENGTH];
    const char *sp;
        len = strlen(cp);
        _nc_STRNCPY(buf2, sp, len);
        buf2[len] = '\\0';
}
"""
        patched = ncurses_remediation.patch_infocmp(source)
        self.assertIn(b"char buf2[MAX_TERMINFO_LENGTH + 1];", patched)
        self.assertIn(b"if ((len = strlen(cp)) > MAX_TERMINFO_LENGTH)", patched)
        self.assertIn(b"len = MAX_TERMINFO_LENGTH;", patched)
        self.assertNotIn(b"        len = strlen(cp);", patched)
        with self.assertRaises(ValueError):
            ncurses_remediation.patch_infocmp(patched)

    def test_unrelated_or_ambiguous_source_is_rejected(self):
        with self.assertRaises(ValueError):
            ncurses_remediation.patch_infocmp(b"char buf2[MAX_TERMINFO_LENGTH];\n")
        duplicate = b"""static void
analyze_string(const char *name, const char *cap, TERMTYPE2 *tp)
{
    char buf2[MAX_TERMINFO_LENGTH];
    char buf2[MAX_TERMINFO_LENGTH];
    len = strlen(cp);
    _nc_STRNCPY(buf2, sp, len);
    buf2[len] = '\\0';
}
"""
        with self.assertRaises(ValueError):
            ncurses_remediation.patch_infocmp(duplicate)

    def test_signed_patch_must_contain_exact_fix(self):
        vendor_patch = b"""Index: progs/infocmp.c
@@ -847,7 +847,7 @@
-    char buf2[MAX_TERMINFO_LENGTH];
+    char buf2[MAX_TERMINFO_LENGTH + 1];
@@ -877,7 +877,8 @@
-\t\tlen = strlen(cp);
+\t\tif ((len = strlen(cp)) > MAX_TERMINFO_LENGTH)
+\t\t    len = MAX_TERMINFO_LENGTH;
"""
        ncurses_remediation.verify_vendor_hunk(vendor_patch)
        with self.assertRaises(ValueError):
            altered = vendor_patch.replace(b"MAX_TERMINFO_LENGTH + 1", b"MAX_TERMINFO_LENGTH")
            ncurses_remediation.verify_vendor_hunk(altered)


if __name__ == "__main__":
    unittest.main()
