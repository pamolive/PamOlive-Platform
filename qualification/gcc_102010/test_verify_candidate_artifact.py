"""Synthetic integrity checks for a downloaded GCC candidate artifact."""

import hashlib
import json
import shutil
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from qualification.gcc_102010 import verify_candidate_artifact as verifier

REVISION = "a" * 40


class CandidateArtifactTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "artifact"
        self.root.mkdir()
        self.archive = Path(self.temporary.name) / "candidate.zip"
        self.binaries = self.root / "binaries"
        self.binaries.mkdir()
        packages = []
        hashes = []
        for name in verifier.PACKAGES:
            path = self.binaries / f"{name}_{verifier.VERSION}_amd64.deb"
            path.write_bytes(f"synthetic:{name}".encode("ascii"))
            sha = hashlib.sha256(path.read_bytes()).hexdigest()
            size = path.stat().st_size
            fields = [
                name,
                verifier.VERSION,
                "amd64",
                "" if name == "gcc-14" else "gcc-14",
                "gcc-14-base",
            ]
            packages.append(
                {"name": name, "path": path.name, "sha256": sha, "size": size, "fields": fields}
            )
            hashes.append(f" {sha} {size} {path.name}")
        stem = f"gcc-14_{verifier.VERSION}_amd64"
        self.buildinfo = self.binaries / f"{stem}.buildinfo"
        self.buildinfo.write_text(
            f"Source: gcc-14\nVersion: {verifier.VERSION}\nArchitecture: amd64\n"
            f"Build-Architecture: amd64\nChecksums-Sha256:\n{chr(10).join(hashes)}\n",
            encoding="ascii",
        )
        buildinfo_hash = hashlib.sha256(self.buildinfo.read_bytes()).hexdigest()
        self.changes = self.binaries / f"{stem}.changes"
        self.changes.write_text(
            f"Source: gcc-14\nVersion: {verifier.VERSION}\nArchitecture: amd64\n"
            f"Checksums-Sha256:\n{chr(10).join(hashes)}\n"
            f" {buildinfo_hash} {self.buildinfo.stat().st_size} {self.buildinfo.name}\n",
            encoding="ascii",
        )
        self.report = {
            "revision": REVISION,
            "schema": "pamolive.gcc-binary-lab-candidate/1",
            "source_hashes": verifier.SOURCE_HASHES,
            "phase": "packages_built_unqualified",
            "authority": False,
            "binary_build_candidate": False,
            "abi_qualified": False,
            "dependency_closure_verified": False,
            "consumers_qualified": False,
            "image_scan_passed": False,
            "builder_image_id": "sha256:" + "b" * 64,
            "container": {"image_id": "sha256:" + "b" * 64},
            "build": {
                "client_rc": 0,
                "exit_code": 0,
                "oom_killed": False,
                "log_truncated": False,
                "stop_reason": [],
            },
            "collected": {
                "package_build_completed": True,
                "metadata": {"checksums_sha256_verified": True},
                "packages": packages,
            },
        }
        self.write_report()

    def write_report(self):
        (self.root / "candidate-report.json").write_text(json.dumps(self.report), encoding="utf-8")

    @staticmethod
    def field(path: Path, name: str) -> str:
        package = path.name.split("_", 1)[0]
        return {
            "Package": package,
            "Version": verifier.VERSION,
            "Architecture": "amd64",
            "Source": "" if package == "gcc-14" else "gcc-14",
            "Depends": "gcc-14-base",
        }[name]

    def verify(self):
        self.write_archive()
        expected = "sha256:" + hashlib.sha256(self.archive.read_bytes()).hexdigest()
        with patch.object(verifier, "package_field", side_effect=self.field):
            return verifier.verify_archive(self.archive, expected, REVISION)

    def write_archive(self):
        with zipfile.ZipFile(self.archive, "w", zipfile.ZIP_DEFLATED) as output:
            output.writestr("binaries/", "")
            output.writestr("test-protocols/", "")
            for path in sorted(self.root.rglob("*")):
                if path.is_file():
                    output.write(path, path.relative_to(self.root).as_posix())

    def test_exact_package_set_is_rechecked_without_release_authority(self):
        result = self.verify()
        self.assertTrue(result["artifact_rechecked"])
        self.assertFalse(result["installable_closure_verified"])
        self.assertFalse(result["release_authority"])
        self.assertEqual(len(result["packages"]), 22)

    def test_altered_package_bytes_are_refused(self):
        package = self.binaries / f"libatomic1_{verifier.VERSION}_amd64.deb"
        package.write_bytes(b"altered")
        with self.assertRaisesRegex(ValueError, "package_checksum:libatomic1"):
            self.verify()

    def test_missing_package_and_extra_file_are_refused(self):
        package = self.binaries / f"cpp-14_{verifier.VERSION}_amd64.deb"
        package.unlink()
        with self.assertRaisesRegex(ValueError, "zip_required_set"):
            self.verify()
        package.write_bytes(b"synthetic:cpp-14")
        (self.binaries / "extra.txt").write_text("unexpected", encoding="ascii")
        with self.assertRaisesRegex(ValueError, "zip_binary_set"):
            self.verify()

    def test_premature_authority_and_timeout_are_refused(self):
        self.report["authority"] = True
        self.write_report()
        with self.assertRaisesRegex(ValueError, "premature_authority"):
            self.verify()
        self.report["authority"] = False
        self.report["build"]["stop_reason"] = ["build_timeout"]
        self.write_report()
        with self.assertRaisesRegex(ValueError, "build_not_complete"):
            self.verify()

    def test_duplicate_json_key_is_refused(self):
        path = self.root / "candidate-report.json"
        path.write_text('{"revision":"x","revision":"y"}', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "duplicate_json_key"):
            self.verify()

    def test_archive_digest_and_traversal_are_refused(self):
        self.write_archive()
        old_digest = "sha256:" + hashlib.sha256(self.archive.read_bytes()).hexdigest()
        with zipfile.ZipFile(self.archive, "a") as output:
            output.writestr("../outside", "malicious")
        with self.assertRaisesRegex(ValueError, "archive_hash_mismatch"):
            verifier.verify_archive(self.archive, old_digest, REVISION)
        digest = "sha256:" + hashlib.sha256(self.archive.read_bytes()).hexdigest()
        with self.assertRaisesRegex(ValueError, "zip_path"):
            verifier.verify_archive(self.archive, digest, REVISION)

    def test_symlinked_archive_is_refused(self):
        self.write_archive()
        actual = self.archive
        self.archive = Path(self.temporary.name) / "alias.zip"
        try:
            self.archive.symlink_to(actual)
        except OSError as error:
            self.skipTest(f"symlink creation unavailable on this host: {error}")
        digest = "sha256:" + hashlib.sha256(actual.read_bytes()).hexdigest()
        with self.assertRaisesRegex(ValueError, "archive_symlink"):
            verifier.verify_archive(self.archive, digest, REVISION)


class RealDebianControlTest(unittest.TestCase):
    @unittest.skipUnless(shutil.which("dpkg-deb"), "dpkg-deb unavailable")
    def test_reads_fields_from_a_real_synthetic_deb(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            control = root / "package" / "DEBIAN"
            control.mkdir(parents=True)
            (control / "control").write_text(
                f"Package: libatomic1\nVersion: {verifier.VERSION}\nArchitecture: amd64\n"
                "Maintainer: PamOlive synthetic test <test@example.invalid>\n"
                "Description: Synthetic control parser fixture\n"
                f"Source: gcc-14 ({verifier.VERSION})\nDepends: gcc-14-base\n",
                encoding="utf-8",
            )
            package = root / "fixture.deb"
            subprocess.run(
                ["dpkg-deb", "--build", str(root / "package"), str(package)],
                check=True,
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(verifier.package_field(package, "Package"), "libatomic1")
            self.assertEqual(verifier.package_field(package, "Version"), verifier.VERSION)
            self.assertEqual(verifier.package_field(package, "Depends"), "gcc-14-base")


if __name__ == "__main__":
    unittest.main()
