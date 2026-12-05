"""Synthetic trust-boundary checks for the disposable installation result."""

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from qualification.gcc_102010 import verify_installed_closure as installed
from qualification.gcc_102010 import verify_isolated_apt_closure as closure


def inputs():
    candidate = {
        "artifact_rechecked": True,
        "revision": "a" * 40,
        "github_archive_sha256": "sha256:" + "b" * 64,
        "builder_image_id": "sha256:" + "c" * 64,
        "packages": [
            {"name": name, "sha256": "d" * 64, "size": 1} for name in sorted(installed.PACKAGES)
        ],
    }
    report = {
        "schema": "pamolive.gcc14-isolated-apt-closure/1",
        "installed_package_set_verified": True,
        "installable_closure_verified": False,
        "version": installed.VERSION,
        "candidate_packages": sorted(installed.PACKAGES),
        "dpkg_status_sha256": "e" * 64,
    }
    return candidate, report


class IsolatedClosureTests(unittest.TestCase):
    def test_build_log_limit_refuses_excess_output(self):
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(closure, "MAX_BUILD_LOG", 1024),
        ):
            with self.assertRaisesRegex(ValueError, "build_log_limit"):
                closure.run(
                    [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'x' * 8192)"],
                    timeout=10,
                    log=Path(temporary) / "build.log",
                )

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "O_NOFOLLOW unavailable")
    def test_copied_dpkg_status_symlink_is_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "target"
            target.write_bytes(b"Package: synthetic\n\n")
            link = Path(temporary) / "link"
            link.symlink_to(target)
            with self.assertRaisesRegex(ValueError, "status_file"):
                closure.read_regular_status(link)

    def test_copied_dpkg_status_must_be_regular_bounded_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "status"
            path.write_bytes(b"Package: synthetic\n\n")
            self.assertEqual(closure.read_regular_status(path), path.read_bytes())
            with self.assertRaisesRegex(ValueError, "status_file"):
                closure.read_regular_status(Path(temporary))
            path.write_bytes(b"")
            with self.assertRaisesRegex(ValueError, "status_file"):
                closure.read_regular_status(path)

    def test_exact_package_set_retains_artifact_binding_and_no_product_authority(self):
        candidate, report = inputs()
        result = closure.check_installation(candidate, report, "sha256:" + "f" * 64)
        self.assertEqual(result["github_archive_sha256"], candidate["github_archive_sha256"])
        self.assertEqual(result["candidate_packages"], candidate["packages"])
        self.assertTrue(result["isolated_apt_closure_verified"])
        self.assertFalse(result["release_authority"])
        self.assertFalse(result["product_image_scan_passed"])

    def test_unverified_artifact_and_incomplete_installation_are_refused(self):
        candidate, report = inputs()
        candidate["artifact_rechecked"] = False
        with self.assertRaisesRegex(ValueError, "artifact_not_verified"):
            closure.check_installation(candidate, report, "sha256:" + "f" * 64)
        candidate["artifact_rechecked"] = True
        report["candidate_packages"].remove("libatomic1")
        with self.assertRaisesRegex(ValueError, "installed_packages"):
            closure.check_installation(candidate, report, "sha256:" + "f" * 64)

    def test_premature_authority_and_wrong_candidate_set_are_refused(self):
        candidate, report = inputs()
        report["installable_closure_verified"] = True
        with self.assertRaisesRegex(ValueError, "premature_install_authority"):
            closure.check_installation(candidate, report, "sha256:" + "f" * 64)
        report["installable_closure_verified"] = False
        candidate["packages"].pop()
        with self.assertRaisesRegex(ValueError, "artifact_packages"):
            closure.check_installation(candidate, report, "sha256:" + "f" * 64)


if __name__ == "__main__":
    unittest.main()
