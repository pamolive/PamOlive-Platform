"""Adversarial, synthetic tests for the Docker Engine Expat byte witness."""

import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from deploy import expat_engine_snapshot as engine
from deploy import expat_image
from deploy import expat_oci_second_pass as second
from tests.test_expat_oci_second_pass import pins
from tests.test_expat_product import SYNTHETIC_PACKAGES, elf, fixture


def encoded(value):
    return (json.dumps(value, sort_keys=True) + "\n").encode()


class ExpatEngineSnapshotTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        raw, self.image_id = fixture()
        self.archive = self.root / "image.tar"
        self.archive.write_bytes(raw)
        self.first = expat_image.examine(self.archive, self.image_id)
        package_pins, elf_pins = pins()
        with (patch.object(second, "PACKAGE_PINS", package_pins),
              patch.object(second, "ELF_PINS", elf_pins)):
            self.second = second.verify(self.archive, self.image_id,
                                        encoded(self.first))
        self.copies = self.root / "copies"
        self.copies.mkdir()
        for filename, (kind, name, _path) in engine.OBJECTS.items():
            body = SYNTHETIC_PACKAGES[name] if kind == "package" else elf(name.encode())
            (self.copies / filename).write_bytes(body)

    def verify(self, *, first=None, second_report=None, image_id=None):
        return engine.verify(self.copies,
                             encoded(self.first if first is None else first),
                             encoded(self.second if second_report is None else second_report),
                             self.image_id if image_id is None else image_id)

    def test_six_stopped_container_copies_match_exact_synthetic_reports(self):
        receipt = self.verify()
        self.assertEqual(receipt["image_id"], self.image_id)
        self.assertEqual(set(receipt["objects"]),
                         {row[1] for row in engine.OBJECTS.values()})
        self.assertTrue(receipt["stopped_container_filesystem_hashed_on_host"])
        for field in ("independent_oci_parser", "source_to_binary_proved",
                      "product_qualified", "authorizes_exception",
                      "publication_authorized"):
            self.assertFalse(receipt[field])

    def test_replaced_installed_elf_is_refused(self):
        (self.copies / "pyexpat.so").write_bytes(elf(b"attacker-module"))
        with self.assertRaisesRegex(ValueError, "engine_object_bytes"):
            self.verify()

    def test_replaced_package_is_refused(self):
        (self.copies / "runtime.deb").write_bytes(b"attacker-package")
        with self.assertRaisesRegex(ValueError, "engine_object_bytes"):
            self.verify()

    def test_missing_extra_and_linked_copies_are_refused(self):
        (self.copies / "sdk.deb").unlink()
        with self.assertRaisesRegex(ValueError, "engine_copy_closure"):
            self.verify()
        (self.copies / "sdk.deb").write_bytes(SYNTHETIC_PACKAGES["libexpat1-dev"])
        (self.copies / "extra").write_bytes(b"unexpected")
        with self.assertRaisesRegex(ValueError, "engine_copy_closure"):
            self.verify()
        (self.copies / "extra").unlink()
        target = self.copies / "sdk.deb"
        target.unlink()
        try:
            target.symlink_to(self.copies / "runtime.deb")
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are unavailable on this filesystem")
        with self.assertRaisesRegex(ValueError, "engine_file_budget"):
            self.verify()

    def test_mixed_reports_and_forged_authority_are_refused(self):
        altered = copy.deepcopy(self.second)
        altered["first_report_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "engine_second_report"):
            self.verify(second_report=altered)
        altered = copy.deepcopy(self.second)
        altered["source_to_binary_proved"] = True
        with self.assertRaisesRegex(ValueError, "engine_forged_authority"):
            self.verify(second_report=altered)
        altered = copy.deepcopy(self.first)
        altered["embedded_packages"]["libexpat1"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "engine_second_report"):
            self.verify(first=altered)
        altered = copy.deepcopy(self.first)
        altered["payload_binding"]["source_to_binary_proved"] = True
        second_report = copy.deepcopy(self.second)
        second_report["first_report_sha256"] = engine.digest(encoded(altered))
        with self.assertRaisesRegex(ValueError, "engine_forged_authority"):
            self.verify(first=altered, second_report=second_report)
        altered = copy.deepcopy(self.first)
        altered["snapshot"]["base_origin_attested"] = True
        second_report["first_report_sha256"] = engine.digest(encoded(altered))
        with self.assertRaisesRegex(ValueError, "engine_forged_authority"):
            self.verify(first=altered, second_report=second_report)
        altered = copy.deepcopy(self.second)
        altered["authorizes_exception"] = True
        with self.assertRaisesRegex(ValueError, "engine_forged_authority"):
            self.verify(second_report=altered)
        altered = copy.deepcopy(self.first)
        altered["source_rebuild"]["new_advisories_admitted"] = True
        second_report = copy.deepcopy(self.second)
        second_report["first_report_sha256"] = engine.digest(encoded(altered))
        with self.assertRaisesRegex(ValueError, "engine_forged_authority"):
            self.verify(first=altered, second_report=second_report)

    def test_wrong_image_or_duplicate_json_key_is_refused(self):
        with self.assertRaisesRegex(ValueError, "engine_first_report"):
            self.verify(image_id="sha256:" + "0" * 64)
        with self.assertRaisesRegex(ValueError, "engine_duplicate_key"):
            engine.verify(self.copies, b'{"schema":1,"schema":2}',
                          encoded(self.second), self.image_id)

    def test_cli_writes_only_data_after_success(self):
        first_path = self.root / "first.json"
        second_path = self.root / "second.json"
        output = self.root / "engine.json"
        first_path.write_bytes(encoded(self.first))
        second_path.write_bytes(encoded(self.second))
        engine.main(["--directory", str(self.copies), "--first-report", str(first_path),
                     "--second-report", str(second_path), "--image-id", self.image_id,
                     "--output", str(output)])
        self.assertFalse(json.loads(output.read_bytes())["publication_authorized"])
        with self.assertRaises(FileExistsError):
            engine.main(["--directory", str(self.copies), "--first-report", str(first_path),
                         "--second-report", str(second_path), "--image-id", self.image_id,
                         "--output", str(output)])

    def test_ci_copies_the_closed_path_set_before_scan(self):
        workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/ci.yml").read_text(
            encoding="utf-8"
        )
        first = workflow.index("- name: Recheck exact OCI Expat package and ELF bytes")
        engine_step = workflow.index(
            "- name: Cross-check Expat bytes through a stopped Docker Engine container"
        )
        scan = workflow.index("- name: Scan the exact image, qualify native matching")
        self.assertLess(first, engine_step)
        self.assertLess(engine_step, scan)
        block = workflow[engine_step:workflow.index("- name: Exercise Jansson", engine_step)]
        names = (block.split("done <<'EXPAT_OBJECTS'\n", 1)[1]
                 .split("\n          EXPAT_OBJECTS", 1)[0])
        self.assertEqual(dict(line.strip().split("|", 1) for line in names.splitlines()),
                         {filename: path for filename, (_kind, _name, path)
                          in engine.OBJECTS.items()})
        self.assertIn("--entrypoint /bin/true", block)
        self.assertIn("docker container cp", block)
        self.assertEqual(block.count("= \"$config_id|created\""), 2)
        self.assertIn("--filter \"label=$label\"", block)
        self.assertNotIn("docker container start", block)
        self.assertNotIn("if: always()", block)


if __name__ == "__main__":
    unittest.main()
