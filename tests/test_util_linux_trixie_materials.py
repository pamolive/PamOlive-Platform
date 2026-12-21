"""Reject altered util-linux package inputs before the runtime transaction."""

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from deploy.native_package_materials import verify_archives
from deploy.util_linux_trixie_materials import load_reviewed, parse


class UtilLinuxMaterialTests(unittest.TestCase):
    def test_reviewed_receipt_has_nine_distinct_packages(self):
        receipt = load_reviewed()
        self.assertEqual(receipt["source"], "util-linux")
        self.assertEqual(len(receipt["packages"]), 9)
        self.assertEqual(len(set(receipt["packages"])), 9)

    def test_receipt_tampering_is_rejected(self):
        original = json.dumps(load_reviewed(), sort_keys=True).encode("utf-8")
        with self.assertRaisesRegex(ValueError, "unreviewed_util_linux_materials"):
            parse(original)

    def test_archive_byte_change_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            payload = b"synthetic-deb-payload"
            package = root / "mount.deb"
            package.write_bytes(payload)
            expected = {
                "mount": {"bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}
            }
            verify_archives(root, "synthetic", ("mount",), expected, scope="util_linux", versioned=False)
            package.write_bytes(payload + b"!")
            with self.assertRaisesRegex(ValueError, "util_linux_package_identity"):
                verify_archives(root, "synthetic", ("mount",), expected, scope="util_linux", versioned=False)
            package.write_bytes(b"!" + payload[1:])
            with self.assertRaisesRegex(ValueError, "util_linux_package_digest"):
                verify_archives(root, "synthetic", ("mount",), expected, scope="util_linux", versioned=False)

    @unittest.skipIf(os.name == "nt", "Windows does not grant symlink creation to this test process")
    def test_archive_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            package = root / "mount.deb"
            package.symlink_to(root / "outside.deb")
            expected = {"mount": {"bytes": 1, "sha256": hashlib.sha256(b"x").hexdigest()}}
            with self.assertRaisesRegex(ValueError, "util_linux_package_identity"):
                verify_archives(root, "synthetic", ("mount",), expected, scope="util_linux", versioned=False)


if __name__ == "__main__":
    unittest.main()
