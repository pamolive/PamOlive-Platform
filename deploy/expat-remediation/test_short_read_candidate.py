"""Pinned source patch tests; the Linux workflow executes the native oracle."""

import json
import tempfile
import unittest
from pathlib import Path

import short_read_candidate as candidate
import test_models


class ShortReadCandidateTests(unittest.TestCase):
    def test_pinned_source_reaches_exact_postimage(self):
        before = candidate.pinned_input(test_models.MATERIALS)
        after = candidate.transform(before)
        self.assertEqual(candidate.sha(after), candidate.SOURCE_POST_SHA256)
        self.assertIn(b"bytesWrittenMore > 0 || errno == EINTR", after)
        self.assertFalse(candidate.proof()["binary_built"])
        self.assertFalse(candidate.proof()["product_qualified"])

    def test_changed_source_or_patch_fails_closed(self):
        before = candidate.pinned_input(test_models.MATERIALS)
        with self.assertRaisesRegex(ValueError, "short_read_source_preimage"):
            candidate.transform(before + b"\nmutation\n")
        original = candidate.read

        def altered(path, maximum):
            raw = original(path, maximum)
            return raw + b"\nmutation\n" if Path(path).name == candidate.PATCH_NAME else raw

        from unittest.mock import patch

        with patch.object(candidate, "read", side_effect=altered):
            with self.assertRaisesRegex(ValueError, "backport_patch_pin"):
                candidate.transform(before)

    def test_both_source_layouts_and_receipt(self):
        before = candidate.pinned_input(test_models.MATERIALS)
        after = candidate.transform(before)
        for debian in (False, True):
            with self.subTest(debian=debian), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                name = (
                    candidate.SOURCE_NAME
                    if debian else candidate.SOURCE_NAME.removeprefix("expat/")
                )
                target = root / name
                target.parent.mkdir(parents=True)
                target.write_bytes(before)
                receipt = root / "receipt.json"
                self.assertEqual(
                    candidate.apply_backport(root, receipt, debian=debian), candidate.proof()
                )
                self.assertEqual(target.read_bytes(), after)
                self.assertEqual(json.loads(receipt.read_text()), candidate.proof())
                with self.assertRaisesRegex(ValueError, "short_read_source_preimage"):
                    candidate.apply_backport(root, root / "second.json", debian=debian)
                self.assertFalse((root / "second.json").exists())


if __name__ == "__main__":
    unittest.main()
