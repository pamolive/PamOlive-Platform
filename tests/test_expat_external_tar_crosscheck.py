"""System-TAR cross-check using only synthetic Docker-save archives."""

import gzip
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from deploy import expat_archive_target_reader as reader
from deploy import expat_external_tar_crosscheck as external
from tests.test_expat_archive_target_reader import append_layer, duplicate_tar
from tests.test_expat_product import SYNTHETIC_PACKAGES, elf, fixture, tar_bytes

REVISION = "a" * 40
TARGET = reader.TARGETS["runtime.deb"]


@unittest.skipUnless(shutil.which("tar"), "system TAR unavailable")
class ExternalTarCrosscheckTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.archive = self.root / "image.tar"
        self.raw, self.image_id = fixture(revision=REVISION)

    def inspect(self, raw=None, image_id=None):
        raw = self.raw if raw is None else raw
        self.archive.write_bytes(raw)
        qualified = {"schema": "pamolive.qualified-image/1",
                     "source": "https://github.com/pamolive/PamOlive-Platform",
                     "revision": REVISION, "platform": "linux/amd64",
                     "image_id": image_id or self.image_id,
                     "archive_sha256": external.digest(raw)}
        return external.inspect(self.archive, qualified, REVISION)

    def test_four_bodies_match_independent_tar_without_promotion(self):
        observed = self.inspect()
        reference = reader.inspect(self.archive, {
            "schema": "pamolive.qualified-image/1",
            "source": "https://github.com/pamolive/PamOlive-Platform",
            "revision": REVISION, "platform": "linux/amd64",
            "image_id": self.image_id,
            "archive_sha256": external.digest(self.raw),
        }, REVISION)
        self.assertEqual(observed["objects"], reference["objects"])
        self.assertTrue(observed["independent_tar_implementation"])
        for field in ("independent_runner_or_transport", "source_to_binary_proved",
                      "product_qualified", "publication_authorized"):
            self.assertFalse(observed[field])

    def test_config_and_layer_identity(self):
        with self.assertRaisesRegex(ValueError, "external_tar_config_hash"):
            self.inspect(image_id="sha256:" + "0" * 64)
        raw, image = append_layer(self.raw, tar_bytes({"note": b"x"}),
                                  alter_config=lambda config:
                                  config["rootfs"]["diff_ids"].__setitem__(
                                      -1, "sha256:" + "0" * 64))
        with self.assertRaisesRegex(ValueError, "external_tar_diff_id"):
            self.inspect(raw, image)

    def test_whiteout_and_replacement(self):
        parent = TARGET.rsplit("/", 1)[0]
        whiteout = parent + "/.wh." + TARGET.rsplit("/", 1)[-1]
        raw, image = append_layer(self.raw, tar_bytes({whiteout: b""}))
        with self.assertRaisesRegex(ValueError, "external_tar_target_missing"):
            self.inspect(raw, image)
        raw, image = append_layer(self.raw, tar_bytes({whiteout: b"", TARGET: b"new"}))
        self.assertEqual(self.inspect(raw, image)["objects"]["runtime.deb"]["sha256"],
                         external.digest(b"new"))

    def test_gzip_and_duplicate_target(self):
        raw, image = append_layer(self.raw, gzip.compress(tar_bytes({TARGET: b"new"})))
        self.assertEqual(self.inspect(raw, image)["objects"]["runtime.deb"]["sha256"],
                         external.digest(b"new"))
        raw, image = append_layer(self.raw, duplicate_tar(TARGET))
        with self.assertRaisesRegex(ValueError, "external_tar_member_identity"):
            self.inspect(raw, image)

    def test_empty_layer_is_valid_and_does_not_change_targets(self):
        reference = self.inspect()["objects"]
        raw, image = append_layer(self.raw, tar_bytes({}))
        result = self.inspect(raw, image)
        self.assertEqual(result["objects"], reference)
        self.assertEqual(result["empty_layers"], 1)

    def test_target_link_and_missing_target_are_refused(self):
        raw, image = fixture(revision=REVISION, mutate_files=lambda files:
                             files.__setitem__(TARGET, ("symlink", "attacker")))
        with self.assertRaisesRegex(ValueError, "external_tar_target_type"):
            self.inspect(raw, image)
        raw, image = append_layer(self.raw, tar_bytes({
            TARGET.rsplit("/", 1)[0] + "/.wh..wh..opq": b"",
        }))
        with self.assertRaisesRegex(ValueError, "external_tar_target_missing"):
            self.inspect(raw, image)

    def test_archive_mutation_and_export_substitution(self):
        self.archive.write_bytes(self.raw[:-1] + b"X")
        with self.assertRaisesRegex(ValueError, "external_tar_archive_changed"):
            external.inspect(self.archive, {
                "schema": "pamolive.qualified-image/1",
                "source": "https://github.com/pamolive/PamOlive-Platform",
                "revision": REVISION, "platform": "linux/amd64",
                "image_id": self.image_id,
                "archive_sha256": external.digest(self.raw),
            }, REVISION)
        observed = self.inspect()
        qualified = self.root / "qualified.json"
        qualified.write_text(json.dumps({
            "schema": "pamolive.qualified-image/1",
            "source": "https://github.com/pamolive/PamOlive-Platform",
            "revision": REVISION, "platform": "linux/amd64",
            "image_id": self.image_id,
            "archive_sha256": external.digest(self.raw),
        }))
        export = self.root / "export"
        export.mkdir()
        bodies = {"runtime.deb": SYNTHETIC_PACKAGES["libexpat1"],
                  "sdk.deb": SYNTHETIC_PACKAGES["libexpat1-dev"],
                  "libexpat.so.1.13.1": elf(b"libexpat.so.1"),
                  "libexpatw.so.1.13.1": elf(b"libexpatw.so.1")}
        for name, body in bodies.items():
            (export / name).write_bytes(body)
        (export / "second-pass.json").write_text("{}")
        (export / "manifest.json").write_text(json.dumps({
            "schema": "pamolive.expat-product-byte-export/1",
            "revision": REVISION, "image_id": self.image_id,
            "archive_sha256_claimed_by_ci": external.digest(self.raw),
            "members": [dict(name=name, source_path=row["path"],
                             bytes=row["bytes"], sha256=row["sha256"])
                        for name, row in observed["objects"].items()],
        }))
        args = ["--archive", str(self.archive), "--qualified-report", str(qualified),
                "--export-dir", str(export), "--revision", REVISION,
                "--output", str(self.root / "result.json")]
        external.main(args)
        self.assertTrue(json.loads((self.root / "result.json").read_text())
                        ["four_exported_bodies_equal"])
        (export / "runtime.deb").write_bytes(b"substituted")
        with self.assertRaisesRegex(ValueError, "external_tar_export_mismatch"):
            external.main([*args[:-1], str(self.root / "rejected.json")])
        self.assertFalse((self.root / "rejected.json").exists())


if __name__ == "__main__":
    unittest.main()
