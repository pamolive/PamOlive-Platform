"""Adversarial checks for a four-body Expat product/R3 comparison."""

import hashlib
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from deploy import expat_image
from deploy import expat_oci_second_pass as second
from deploy import expat_product_bytes_compare as compare
from tests.test_expat_oci_second_pass import pins
from tests.test_expat_product import SYNTHETIC_PACKAGES, fixture


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class ExpatProductBytesCompareTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        raw, self.image_id = fixture(revision="a" * 40)
        archive = self.root / "image.tar"
        archive.write_bytes(raw)
        report = expat_image.examine(archive, self.image_id)
        self.package_pins, self.elf_pins = pins()
        proof = self.root / "proof"
        proof.mkdir()
        self.export = proof / "expat-product-bytes"
        with (patch.object(second, "PACKAGE_PINS", self.package_pins),
              patch.object(second, "ELF_PINS", self.elf_pins)):
            receipt, facts, config = second.verify(
                archive, self.image_id, expat_image.report_bytes(report),
                return_facts=True)
            qualified = json.dumps({
                "schema": "pamolive.qualified-image/1",
                "source": second.image.SOURCE,
                "revision": "a" * 40,
                "platform": "linux/amd64",
                "image_id": self.image_id,
                "archive_sha256": sha(raw),
            }).encode()
            second.export_verified_bytes(
                facts, receipt, config, qualified, self.export,
                "a" * 40, "123", "2")
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w:",
                          format=tarfile.USTAR_FORMAT) as tar:
            for name, package in zip(compare.PACKAGE_NAMES,
                                     ("libexpat1", "libexpat1-dev"), strict=True):
                body = SYNTHETIC_PACKAGES[package]
                entry = tarfile.TarInfo(name)
                entry.size = len(body)
                entry.mode = 0o644
                entry.uid = entry.gid = entry.mtime = 0
                tar.addfile(entry, io.BytesIO(body))
        self.packages = self.root / "packages.tar"
        self.packages.write_bytes(stream.getvalue())
        self.comparison = self.root / "compare.json"
        self.comparison.write_text(json.dumps({
            "schema": "pamolive.expat-independent-byte-compare/2",
            "revision": "a" * 40,
            "run_id": 456,
            "run_attempt": 1,
            "byte_equal": True,
            "marked_package_payload_reverified": True,
            "fixed4_admitted": False,
            "authorizes_exception": False,
            "source_to_binary_proved": False,
            "product_qualified": False,
            "publication_authorized": False,
            "package_archive_sha256": [sha(stream.getvalue())] * 2,
            "packages": [
                {"name": name, "bytes": len(SYNTHETIC_PACKAGES[package]),
                 "sha256": sha(SYNTHETIC_PACKAGES[package])}
                for name, package in zip(compare.PACKAGE_NAMES,
                                         ("libexpat1", "libexpat1-dev"), strict=True)
            ],
        }), encoding="utf-8")

    def verified(self):
        with (patch.object(second, "PACKAGE_PINS", self.package_pins),
              patch.object(second, "ELF_PINS", self.elf_pins)):
            return compare.compare(self.export, self.packages, self.comparison)

    def test_exact_export_matches_both_clean_r3_packages_and_elf_payloads(self):
        result = self.verified()
        self.assertTrue(result["exported_bytes_equal_to_r3"])
        self.assertEqual(result["matched_bodies"], list(compare.NAMES))
        self.assertEqual((result["image_id_claimed_by_export"],
                          result["product_run_id_claimed_by_export"]),
                         (self.image_id, 123))
        self.assertFalse(result["github_artifact_identity_verified"])
        for field in ("independent_oci_reextraction", "source_to_binary_proved",
                      "product_qualified", "publication_authorized"):
            self.assertFalse(result[field])

    def test_changed_exported_elf_is_refused_before_r3_comparison(self):
        target = self.export / "libexpat.so.1.13.1"
        target.write_bytes(target.read_bytes() + b"X")
        with self.assertRaisesRegex(ValueError, "product_bytes_export_hash"):
            self.verified()

    def test_extra_exported_file_and_forged_authority_are_refused(self):
        (self.export / "extra.txt").write_text("no", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "product_bytes_namespace"):
            self.verified()
        (self.export / "extra.txt").unlink()
        manifest_path = self.export / "manifest.json"
        manifest = json.loads(manifest_path.read_bytes())
        manifest["product_qualified"] = True
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "product_bytes_manifest_identity"):
            self.verified()

    def test_r3_comparison_must_bind_same_sha_and_package_archive(self):
        row = json.loads(self.comparison.read_bytes())
        row["revision"] = "b" * 40
        self.comparison.write_text(json.dumps(row), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "product_bytes_r3_comparison"):
            self.verified()

    def test_r3_forged_authority_or_run_identity_is_refused(self):
        row = json.loads(self.comparison.read_bytes())
        for field, value in (("authorizes_exception", True),
                             ("fixed4_admitted", True),
                             ("run_id", "forged"),
                             ("run_attempt", -7)):
            changed = row | {field: value}
            self.comparison.write_text(json.dumps(changed), encoding="utf-8")
            with self.subTest(field=field):
                with self.assertRaisesRegex(ValueError, "product_bytes_r3_comparison"):
                    self.verified()

    def test_r3_tar_extra_member_is_refused(self):
        raw = self.packages.read_bytes()
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w:",
                          format=tarfile.USTAR_FORMAT) as tar:
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as original:
                for entry in original:
                    body = original.extractfile(entry).read()
                    tar.addfile(entry, io.BytesIO(body))
            extra = tarfile.TarInfo("extra.deb")
            extra.size = 1
            tar.addfile(extra, io.BytesIO(b"x"))
        self.packages.write_bytes(stream.getvalue())
        with self.assertRaisesRegex(ValueError, "product_bytes_r3_tar_member"):
            self.verified()


if __name__ == "__main__":
    unittest.main()
