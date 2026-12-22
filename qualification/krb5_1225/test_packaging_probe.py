"""Adversarial checks for the 1.22.5 packaging DATA probe."""

import unittest
from unittest.mock import patch

from qualification.krb5_1225 import packaging_probe as probe


class PackagingProbeTests(unittest.TestCase):
    def test_exact_package_series_and_omission_review_flags(self):
        result = probe.probe()
        self.assertEqual(len(result["measured_series"]), 16)
        self.assertEqual(len(result["changed_prior_preimages"]), 5)
        self.assertEqual(
            sum(row["semantic_reinspection_required"] for row in result["measured_series"]), 3
        )
        self.assertTrue(result["compatibility_patch_exact_context"])
        self.assertFalse(result["all_omitted_patch_semantics_reviewed"])
        self.assertFalse(result["product_admitted"])

    def test_changed_packaging_is_rejected_before_archive_parse(self):
        with patch.object(probe.source, "read", return_value=b"changed"):
            with self.assertRaisesRegex(ValueError, "packaging_pin"):
                probe.pinned_packaging()

    def test_changed_rebased_patch_is_rejected_before_application(self):
        row = {"rebased_sha256": "0" * 64}
        with self.assertRaisesRegex(ValueError, "rebased_patch_pin"):
            probe.apply_row({}, row, b"changed")


if __name__ == "__main__":
    unittest.main()
