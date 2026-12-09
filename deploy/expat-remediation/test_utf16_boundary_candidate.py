"""Pure checks for the pinned UTF-16 boundary source delta."""

import hashlib
import unittest

import test_models
import utf16_boundary_candidate as candidate
from common import HERE


class Utf16BoundaryCandidateTests(unittest.TestCase):
    def test_exact_authenticated_source_reaches_pinned_postimage(self):
        before = candidate.pinned_input(test_models.MATERIALS)
        patch = (HERE / candidate.PATCH).read_bytes()
        after = candidate.transform(before, patch)
        self.assertEqual(hashlib.sha256(before).hexdigest(), candidate.PRE_SHA256)
        self.assertEqual(hashlib.sha256(after).hexdigest(), candidate.POST_SHA256)
        self.assertIn(b"maxBytesToCopy", after)
        self.assertNotIn(b"\r\n", after)
        self.assertFalse(candidate.proof()["binary_built"])
        self.assertFalse(candidate.proof()["advisory_admitted"])
        self.assertFalse(candidate.proof()["product_qualified"])

    def test_modified_source_or_patch_is_rejected(self):
        before = candidate.pinned_input(test_models.MATERIALS)
        patch = (HERE / candidate.PATCH).read_bytes()
        with self.assertRaisesRegex(ValueError, "utf16_source_preimage"):
            candidate.transform(before + b"\nmutation\n", patch)
        with self.assertRaisesRegex(ValueError, "backport_patch_pin"):
            candidate.transform(before, patch + b"\nmutation\n")


if __name__ == "__main__":
    unittest.main()
