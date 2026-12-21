"""Synthetic, adversarial checks for the same-job Expat OCI second pass."""

import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from deploy import expat_image
from deploy import expat_oci_second_pass as second
from tests.test_expat_product import SYNTHETIC_PACKAGES, elf, fixture


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pins():
    packages = {
        name: (second.PACKAGE_PINS[name][0], len(SYNTHETIC_PACKAGES[name]),
               sha(SYNTHETIC_PACKAGES[name]))
        for name in second.PACKAGE_PINS
    }
    elves = {
        name: (alias, target, sha(elf(name.encode())))
        for name, (alias, target, _) in second.ELF_PINS.items()
    }
    return packages, elves


def encoded(report):
    return expat_image.report_bytes(report)


class ExpatOciSecondPassTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.raw, self.image_id = fixture(revision="a" * 40)
        self.archive = self.root / "image.tar"
        self.archive.write_bytes(self.raw)
        self.report = expat_image.examine(self.archive, self.image_id)
        self.package_pins, self.elf_pins = pins()
        self.qualified_raw = json.dumps({
            "schema": "pamolive.qualified-image/1",
            "source": second.image.SOURCE,
            "revision": "a" * 40,
            "platform": "linux/amd64",
            "image_id": self.image_id,
            "archive_sha256": sha(self.raw),
        }).encode()

    def verify(self, *, archive=None, image_id=None, report=None):
        with (patch.object(second, "PACKAGE_PINS", self.package_pins),
              patch.object(second, "ELF_PINS", self.elf_pins)):
            return second.verify(
                self.archive if archive is None else archive,
                self.image_id if image_id is None else image_id,
                encoded(self.report if report is None else report),
            )

    def replacement(self, path, raw):
        altered, image_id = fixture(
            mutate_files=lambda files: files.__setitem__(path, raw)
        )
        archive = self.root / "replacement.tar"
        archive.write_bytes(altered)
        report = copy.deepcopy(self.report)
        report["image_id"] = image_id
        report["archive_sha256"] = sha(altered)
        return archive, image_id, report

    def test_exact_synthetic_image_is_data_only(self):
        receipt = self.verify()
        self.assertTrue(receipt["second_expat_check_completed"])
        self.assertTrue(receipt["shared_generic_oci_reader"])
        self.assertEqual(receipt["archive_sha256"], sha(self.raw))
        self.assertEqual(set(receipt["packages"]), set(second.PACKAGE_PINS))
        self.assertEqual(set(receipt["active_elf_sha256"]), set(second.ELF_PINS))
        for name in ("independent_runner_or_transport_verified",
                     "source_to_binary_proved", "product_qualified",
                     "authorizes_exception", "publication_authorized"):
            self.assertFalse(receipt[name])

    def test_archive_alteration_refused_even_when_config_bytes_unchanged(self):
        altered = self.root / "altered.tar"
        altered.write_bytes(self.raw[:-1] + b"X")
        with self.assertRaisesRegex(ValueError, "second_pass_report_archive"):
            self.verify(archive=altered)

    def test_substituted_package_refused_with_forged_report_identity(self):
        archive, image_id, report = self.replacement(
            second.PACKAGE_PINS["libexpat1"][0], b"attacker-package"
        )
        with self.assertRaisesRegex(ValueError, "second_pass_package_bytes"):
            self.verify(archive=archive, image_id=image_id, report=report)

    def test_substituted_elf_refused_with_forged_report_identity(self):
        archive, image_id, report = self.replacement(
            second.ELF_PINS["pyexpat"][1], elf(b"attacker-module")
        )
        with self.assertRaisesRegex(ValueError, "second_pass_elf_bytes"):
            self.verify(archive=archive, image_id=image_id, report=report)

    def test_wrong_image_id_refused_even_when_report_agrees(self):
        wrong = "sha256:" + "0" * 64
        report = copy.deepcopy(self.report)
        report["image_id"] = wrong
        with self.assertRaisesRegex(ValueError, "second_pass_config_id"):
            self.verify(image_id=wrong, report=report)

    def test_report_package_substitution_and_duplicate_key_refused(self):
        report = copy.deepcopy(self.report)
        report["embedded_packages"]["libexpat1"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "second_pass_package_report"):
            self.verify(report=report)
        raw = encoded(self.report).replace(
            b'"product_qualified": false',
            b'"product_qualified": false, "product_qualified": false', 1,
        )
        with self.assertRaisesRegex(ValueError, "second_pass_duplicate_key"):
            second.verify(self.archive, self.image_id, raw)

    def test_forged_authority_fields_refused(self):
        report = copy.deepcopy(self.report)
        report["publication_authorized"] = True
        with self.assertRaisesRegex(ValueError, "second_pass_report_authority"):
            self.verify(report=report)
        report = copy.deepcopy(self.report)
        report["payload_binding"]["source_to_binary_proved"] = True
        with self.assertRaisesRegex(ValueError, "second_pass_report_closure"):
            self.verify(report=report)

    def test_missing_object_and_bad_alias_refused(self):
        missing, image_id = fixture(
            mutate_files=lambda files: files.pop(second.ELF_PINS["_elementtree"][1])
        )
        archive = self.root / "missing.tar"
        archive.write_bytes(missing)
        report = copy.deepcopy(self.report)
        report["image_id"] = image_id
        report["archive_sha256"] = sha(missing)
        with self.assertRaisesRegex(ValueError, "second_pass_objects_missing"):
            self.verify(archive=archive, image_id=image_id, report=report)

        alias = second.ELF_PINS["libexpat.so.1"][0]
        altered, image_id = fixture(
            mutate_files=lambda files: files.__setitem__(alias, ("symlink", "wrong.so"))
        )
        archive = self.root / "bad-alias.tar"
        archive.write_bytes(altered)
        report["image_id"] = image_id
        report["archive_sha256"] = sha(altered)
        with self.assertRaisesRegex(ValueError, "second_pass_elf_alias"):
            self.verify(archive=archive, image_id=image_id, report=report)

    def test_cli_refusal_creates_no_data_receipt(self):
        report = self.root / "first-report.json"
        report.write_bytes(encoded(self.report))
        output = self.root / "second-pass.json"
        with self.assertRaisesRegex(ValueError, "second_pass_package_bytes"):
            second.main(["--archive", str(self.archive), "--image-id", self.image_id,
                         "--source-report", str(report), "--output", str(output)])
        self.assertFalse(output.exists())

    def test_cli_writes_only_closed_synthetic_data_receipt(self):
        report = self.root / "first-report.json"
        report.write_bytes(encoded(self.report))
        output = self.root / "second-pass.json"
        with (patch.object(second, "PACKAGE_PINS", self.package_pins),
              patch.object(second, "ELF_PINS", self.elf_pins)):
            second.main(["--archive", str(self.archive), "--image-id", self.image_id,
                         "--source-report", str(report), "--output", str(output)])
        data = json.loads(output.read_bytes())
        self.assertEqual(data["schema"], "pamolive.expat-oci-second-pass/1")
        self.assertEqual(data["archive_sha256"], sha(self.raw))
        self.assertFalse(data["publication_authorized"])
        self.assertEqual(set(self.root.iterdir()), {self.archive, report, output})

    def test_export_contains_only_four_verified_public_bodies(self):
        proof = self.root / "proof"
        proof.mkdir()
        destination = proof / "expat-product-bytes"
        with (patch.object(second, "PACKAGE_PINS", self.package_pins),
              patch.object(second, "ELF_PINS", self.elf_pins)):
            receipt, facts, config = second.verify(
                self.archive, self.image_id, encoded(self.report), return_facts=True)
            second.export_verified_bytes(
                facts, receipt, config, self.qualified_raw, destination,
                "a" * 40, "123", "2")
        self.assertEqual(
            {entry.name for entry in destination.iterdir()},
            {"manifest.json", "second-pass.json", "runtime.deb", "sdk.deb",
             "libexpat.so.1.13.1", "libexpatw.so.1.13.1"},
        )
        self.assertEqual((destination / "runtime.deb").read_bytes(),
                         SYNTHETIC_PACKAGES["libexpat1"])
        self.assertEqual((destination / "sdk.deb").read_bytes(),
                         SYNTHETIC_PACKAGES["libexpat1-dev"])
        self.assertEqual((destination / "libexpat.so.1.13.1").read_bytes(),
                         elf(b"libexpat.so.1"))
        self.assertEqual((destination / "libexpatw.so.1.13.1").read_bytes(),
                         elf(b"libexpatw.so.1"))
        manifest = json.loads((destination / "manifest.json").read_bytes())
        nested_receipt = (destination / "second-pass.json").read_bytes()
        self.assertEqual(sha(nested_receipt),
                         manifest["second_pass_receipt_sha256"])
        self.assertEqual(json.loads(nested_receipt), receipt)
        self.assertEqual(manifest["image_id"], self.image_id)
        self.assertEqual(manifest["archive_sha256_claimed_by_ci"],
                         receipt["archive_sha256"])
        self.assertEqual((manifest["revision"], manifest["run_id"],
                          manifest["run_attempt"]), ("a" * 40, 123, 2))
        self.assertEqual(len(manifest["members"]), 4)
        for row in manifest["members"]:
            body = (destination / row["name"]).read_bytes()
            self.assertEqual((len(body), sha(body)),
                             (row["bytes"], row["sha256"]))
        for name in ("independent_oci_reextraction", "source_to_binary_proved",
                     "product_qualified", "publication_authorized"):
            self.assertFalse(manifest[name])
        self.assertFalse((self.root / "expat-product-bytes.pending").exists())

    def test_export_refuses_bad_archive_before_creating_any_bodies(self):
        proof = self.root / "proof"
        proof.mkdir()
        altered = self.root / "altered.tar"
        altered.write_bytes(self.raw[:-1] + b"X")
        with (patch.object(second, "PACKAGE_PINS", self.package_pins),
              patch.object(second, "ELF_PINS", self.elf_pins)):
            with self.assertRaisesRegex(ValueError, "second_pass_report_archive"):
                second.verify(altered, self.image_id, encoded(self.report),
                              return_facts=True)
        self.assertEqual(list(proof.iterdir()), [])
        self.assertFalse((self.root / "expat-product-bytes.pending").exists())

    def test_export_rejects_existing_destination_and_bad_run_identity(self):
        proof = self.root / "proof"
        proof.mkdir()
        destination = proof / "expat-product-bytes"
        destination.mkdir()
        with (patch.object(second, "PACKAGE_PINS", self.package_pins),
              patch.object(second, "ELF_PINS", self.elf_pins)):
            receipt, facts, config = second.verify(
                self.archive, self.image_id, encoded(self.report), return_facts=True)
            with self.assertRaisesRegex(ValueError, "second_pass_export_destination"):
                second.export_verified_bytes(
                    facts, receipt, config, self.qualified_raw, destination,
                    "a" * 40, "123", "2")
            destination.rmdir()
            with self.assertRaisesRegex(ValueError, "second_pass_export_run"):
                second.export_verified_bytes(
                    facts, receipt, config, self.qualified_raw, destination,
                    "a" * 40, "0", "2")
        self.assertEqual(list(proof.iterdir()), [])

    def test_cli_export_is_bound_to_synthetic_run_and_image(self):
        proof = self.root / "proof"
        proof.mkdir()
        report = proof / "first-report.json"
        report.write_bytes(encoded(self.report))
        qualified = proof / "qualified.json"
        qualified.write_bytes(self.qualified_raw)
        output = proof / "second-pass.json"
        destination = proof / "expat-product-bytes"
        with (patch.object(second, "PACKAGE_PINS", self.package_pins),
              patch.object(second, "ELF_PINS", self.elf_pins)):
            second.main(["--archive", str(self.archive), "--image-id", self.image_id,
                         "--source-report", str(report), "--output", str(output),
                         "--export-dir", str(destination), "--revision", "a" * 40,
                         "--run-id", "42", "--run-attempt", "3",
                         "--qualified-report", str(qualified)])
        manifest = json.loads((destination / "manifest.json").read_bytes())
        receipt = json.loads(output.read_bytes())
        self.assertEqual((manifest["image_id"], manifest["archive_sha256_claimed_by_ci"]),
                         (receipt["image_id"], receipt["archive_sha256"]))
        self.assertEqual((manifest["revision"], manifest["run_id"],
                          manifest["run_attempt"]), ("a" * 40, 42, 3))

    def test_export_rejects_mismatched_revision_and_preexisting_receipt(self):
        proof = self.root / "proof"
        proof.mkdir()
        report = proof / "first-report.json"
        report.write_bytes(encoded(self.report))
        qualified = proof / "qualified.json"
        qualified.write_bytes(self.qualified_raw)
        destination = proof / "expat-product-bytes"
        output = proof / "second-pass.json"
        args = ["--archive", str(self.archive), "--image-id", self.image_id,
                "--source-report", str(report), "--output", str(output),
                "--export-dir", str(destination), "--revision", "a" * 40,
                "--run-id", "42", "--run-attempt", "3",
                "--qualified-report", str(qualified)]
        with (patch.object(second, "PACKAGE_PINS", self.package_pins),
              patch.object(second, "ELF_PINS", self.elf_pins)):
            with self.assertRaisesRegex(ValueError, "Image source, revision"):
                second.main(args[:args.index("--revision") + 1]
                            + ["b" * 40] + args[args.index("--run-id"):])
            self.assertFalse(destination.exists())
            self.assertTrue(json.loads(output.read_bytes())
                            ["second_expat_check_completed"])
            output.write_text("preexisting", encoding="utf-8")
            with self.assertRaises(FileExistsError):
                second.main(args)
            self.assertFalse(destination.exists())

    def test_production_pins_match_existing_reviewed_bytes(self):
        self.assertEqual(
            {name: row[1:] for name, row in second.PACKAGE_PINS.items()},
            expat_image.REVIEWED_PACKAGE_PINS,
        )
        self.assertEqual(
            {name: row[2] for name, row in second.ELF_PINS.items()},
            expat_image.REVIEWED_ACTIVE_ELF,
        )

    def test_public_pin_review_metadata_is_exact(self):
        root = Path(__file__).resolve().parents[1]
        source = (root / "deploy/expat_oci_second_pass.py").read_text(
            encoding="utf-8"
        ).splitlines()
        baseline = json.loads((root / ".secrets.baseline").read_bytes())
        name = "deploy/expat_oci_second_pass.py"
        entries = baseline["results"][name]
        pins = [row[2] for row in second.PACKAGE_PINS.values()]
        pins.extend(row[2] for row in second.ELF_PINS.values())
        self.assertEqual(len(entries), len(pins))
        for pin in pins:
            matches = [number for number, line in enumerate(source, 1) if pin in line]
            self.assertEqual(len(matches), 1)
            self.assertEqual([row for row in entries if row["line_number"] == matches[0]], [
                {"type": "Hex High Entropy String", "filename": name,
                 "hashed_secret": hashlib.sha1(pin.encode("ascii")).hexdigest(),
                 "is_verified": False, "line_number": matches[0],
                 "is_secret": False}
            ])

    def test_workflow_requires_second_pass_before_unchanged_scan(self):
        workflow = (Path(__file__).resolve().parents[1]
                    / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        first = workflow.index("python -m deploy.expat_image --archive")
        second_step = workflow.index(
            "- name: Recheck exact OCI Expat package and ELF bytes without promotion"
        )
        scan = workflow.index("- name: Scan the exact image, qualify native matching")
        self.assertLess(first, second_step)
        self.assertLess(second_step, scan)
        block = workflow[second_step:workflow.index("- name: Exercise Jansson", second_step)]
        self.assertIn("python -m deploy.expat_oci_second_pass", block)
        self.assertIn('--output "$proof/expat-oci-second-pass.json"', block)
        self.assertIn('--export-dir "$proof/expat-product-bytes"', block)
        self.assertIn('--revision "$GITHUB_SHA"', block)
        self.assertIn('--run-id "$GITHUB_RUN_ID"', block)
        self.assertIn('--run-attempt "$GITHUB_RUN_ATTEMPT"', block)
        self.assertIn(
            '--qualified-report "$RUNNER_TEMP/pamolive-qualified-image/qualified-image.json"',
            block,
        )
        self.assertNotIn("upload-artifact", block)
        self.assertNotIn("if: always()", block)
        self.assertIn("run: bash deploy/check_image_scan_ci.sh", workflow[scan:])


if __name__ == "__main__":
    unittest.main()
