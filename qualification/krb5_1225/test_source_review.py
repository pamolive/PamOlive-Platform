"""Adversarial byte-pin checks for the non-admitted Kerberos source candidate."""

import unittest
from unittest.mock import patch

from qualification.krb5_1225 import source_review


class SourceReviewTests(unittest.TestCase):
    def test_exact_signed_source_delta_and_patch_contexts(self):
        result = source_review.review()
        self.assertEqual(len(result["old_rebased_patches_with_exact_context"]), 10)
        self.assertFalse(result["product_admitted"])

    def test_mutated_source_is_rejected_before_archive_parse(self):
        with patch.object(source_review, "read", return_value=b"changed"):
            with self.assertRaisesRegex(ValueError, "material_pin"):
                source_review.pinned(source_review.NEW)

    def test_mutated_signature_is_rejected(self):
        with patch.object(source_review, "read", return_value=b"changed"):
            with self.assertRaisesRegex(ValueError, "material_pin"):
                source_review.pinned(source_review.SIGNATURE)


if __name__ == "__main__":
    unittest.main()
