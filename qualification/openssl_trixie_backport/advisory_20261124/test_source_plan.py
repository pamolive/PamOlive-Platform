from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest

from .apply_patches import ADVISORIES, INPUTS, verified_patches


class SourcePlanTests(unittest.TestCase):
    def test_all_reviewed_production_patches_match(self):
        self.assertEqual(
            list(verified_patches(INPUTS)),
            [f"pamolive-CVE-2026-{cve}.patch" for cve in ADVISORIES],
        )

    def test_rejects_a_changed_or_missing_patch(self):
        with TemporaryDirectory() as temporary:
            inputs = Path(temporary) / "inputs"
            shutil.copytree(INPUTS, inputs)
            patch = inputs / "patches/CVE-2026-84785.patch"
            with patch.open("ab") as stream:
                stream.write(b"\n")
            with self.assertRaisesRegex(ValueError, "does not match"):
                verified_patches(inputs)
            patch.unlink()
            with self.assertRaisesRegex(ValueError, "patch directory"):
                verified_patches(inputs)
