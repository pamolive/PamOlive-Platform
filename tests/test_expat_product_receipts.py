"""Adversarial tests for non-authorizing Expat receipt cross-checks."""

import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from deploy import expat_product_receipts as target

REVISION = "a" * 40
ARCHIVE = "b" * 64
IMAGE_ID = "sha256:" + "c" * 64
PACKAGES = [
    {"name": "libexpat1_2.10.0-1+pamolive5_amd64.deb", "version": target.VERSION,
     "architecture": "amd64", "bytes": 123, "sha256": "1" * 64},
    {"name": "libexpat1-dev_2.10.0-1+pamolive5_amd64.deb", "version": target.VERSION,
     "architecture": "amd64", "bytes": 456, "sha256": "2" * 64},
]


def encoded(value):
    return (json.dumps(value, sort_keys=True) + "\n").encode()


def fixture():
    compare = {
        "schema": "pamolive.expat-independent-byte-compare/1",
        "revision": REVISION,
        "byte_equal": True,
        "source_to_binary_proved": False,
        "product_qualified": False,
        "fixed4_admitted": False,
        "authorizes_exception": False,
        "publication_authorized": False,
        "packages": copy.deepcopy(PACKAGES),
    }
    embedded = {}
    for row in PACKAGES:
        package = row["name"].split("_", 1)[0]
        embedded[package] = {
            "path": target.PACKAGE_PATHS[package] + row["name"],
            "bytes": row["bytes"], "sha256": row["sha256"],
        }
    image = {
        "schema": "pamolive.expat-product-image/3",
        "image_id": IMAGE_ID,
        "archive_sha256": ARCHIVE,
        "fixed4_admitted": False,
        "product_qualified": False,
        "embedded_packages": embedded,
        "payload_binding": {
            "schema": "pamolive.expat-deb-payload-binding/1",
            "runtime_sha256": PACKAGES[0]["sha256"],
            "sdk_sha256": PACKAGES[1]["sha256"],
            "source_to_binary_proved": False,
            "product_qualified": False,
            "authorizes_exception": False,
        },
    }
    policy = {
        "schema": "pamolive.image-scan-result.v1",
        "config_id": IMAGE_ID,
        "passed": False,
        "expat_binding": {
            "archive_sha256": ARCHIVE,
            "image_id": IMAGE_ID,
            "report_sha256": hashlib.sha256(encoded(image)).hexdigest(),
            "authorizes_exception": False,
        },
    }
    return compare, image, policy


class ReceiptConsistencyTests(unittest.TestCase):
    def run_rows(self, compare, image, policy):
        return target.check(encoded(compare), encoded(image), encoded(policy),
                            revision=REVISION)

    def test_exact_consistency_is_diagnostic_only(self):
        result = self.run_rows(*fixture())
        self.assertTrue(result["receipt_consistency_verified"])
        for field in ("product_revision_authenticated",
                      "artifact_transport_authenticated", "oci_archive_reverified",
                      "source_to_binary_proved", "product_qualified",
                      "publication_authorized"):
            self.assertFalse(result[field])

    def test_new_comparison_requires_package_payload_and_preserves_v1(self):
        compare, image, policy = fixture()
        legacy = self.run_rows(compare, image, policy)
        self.assertTrue(legacy["receipt_consistency_verified"])
        self.assertEqual(legacy["schema"],
                         "pamolive.expat-product-receipt-consistency/1")
        self.assertNotIn("marked_package_payload_reverified", legacy)
        compare["schema"] = "pamolive.expat-independent-byte-compare/2"
        with self.assertRaisesRegex(ValueError,
                                    "marked_package_payload_not_reverified"):
            self.run_rows(compare, image, policy)
        compare["marked_package_payload_reverified"] = True
        current = self.run_rows(compare, image, policy)
        self.assertTrue(current["receipt_consistency_verified"])
        self.assertEqual(current["schema"],
                         "pamolive.expat-product-receipt-consistency/2")
        self.assertTrue(current["marked_package_payload_reverified"])
        compare["marked_package_payload_reverified"] = False
        with self.assertRaisesRegex(ValueError,
                                    "marked_package_payload_not_reverified"):
            self.run_rows(compare, image, policy)
        compare["schema"] = "pamolive.expat-independent-byte-compare/1"
        with self.assertRaisesRegex(ValueError, "historical_comparison_schema"):
            self.run_rows(compare, image, policy)

    def test_revision_and_authority_substitution_refused(self):
        compare, image, policy = fixture()
        compare["revision"] = "d" * 40
        with self.assertRaisesRegex(ValueError, "independent_comparison"):
            self.run_rows(compare, image, policy)
        compare, image, policy = fixture()
        compare["publication_authorized"] = True
        with self.assertRaisesRegex(ValueError, "comparison_authority"):
            self.run_rows(compare, image, policy)
        compare, image, policy = fixture()
        image["product_qualified"] = True
        with self.assertRaisesRegex(ValueError, "image_report_authority"):
            self.run_rows(compare, image, policy)

    def test_package_substitution_and_mixed_sdk_refused(self):
        compare, image, policy = fixture()
        image["embedded_packages"]["libexpat1"]["sha256"] = "e" * 64
        with self.assertRaisesRegex(ValueError, "embedded_package_mismatch"):
            self.run_rows(compare, image, policy)
        compare, image, policy = fixture()
        compare["packages"][1]["sha256"] = "e" * 64
        with self.assertRaisesRegex(ValueError, "embedded_package_mismatch"):
            self.run_rows(compare, image, policy)
        compare, image, policy = fixture()
        image["payload_binding"]["sdk_sha256"] = "e" * 64
        with self.assertRaisesRegex(ValueError, "payload_receipt_mismatch"):
            self.run_rows(compare, image, policy)

    def test_scan_report_and_archive_substitution_refused(self):
        compare, image, policy = fixture()
        policy["expat_binding"]["report_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "scan_expat_binding"):
            self.run_rows(compare, image, policy)
        compare, image, policy = fixture()
        policy["config_id"] = "sha256:" + "0" * 64
        with self.assertRaisesRegex(ValueError, "scan_image_identity"):
            self.run_rows(compare, image, policy)
        compare, image, policy = fixture()
        image["archive_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "scan_expat_binding"):
            self.run_rows(compare, image, policy)

    def test_duplicate_keys_and_invalid_values_refused(self):
        compare, image, policy = fixture()
        raw = encoded(compare).replace(b'"byte_equal": true',
                                       b'"byte_equal": true, "byte_equal": true')
        with self.assertRaisesRegex(ValueError, "duplicate_json_key"):
            target.check(raw, encoded(image), encoded(policy), revision=REVISION)
        compare["packages"].append(copy.deepcopy(compare["packages"][0]))
        with self.assertRaisesRegex(ValueError, "comparison_packages"):
            self.run_rows(compare, image, policy)

    def test_receipt_file_reader_refuses_symlink_and_oversize(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            regular = root / "report.json"
            regular.write_bytes(b"abc")
            self.assertEqual(target.read_regular(regular, 3), b"abc")
            with self.assertRaisesRegex(ValueError, "receipt_file_type_or_size"):
                target.read_regular(regular, 2)
            alias = root / "alias.json"
            try:
                alias.symlink_to(regular)
            except OSError:
                return  # Windows accounts without symlink privileges
            with self.assertRaisesRegex(ValueError, "receipt_file_type_or_size"):
                target.read_regular(alias, 3)


if __name__ == "__main__":
    unittest.main()
