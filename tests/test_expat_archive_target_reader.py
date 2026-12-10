"""Synthetic Docker-save archives only; no Docker, network or real secrets."""

import gzip
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

from deploy import expat_archive_target_reader as reader
from tests.test_expat_product import SYNTHETIC_PACKAGES, elf, fixture, tar_bytes

REVISION = "a" * 40
TARGET = reader.TARGETS["runtime.deb"]


def append_layer(archive_raw, layer_raw, *, alter_manifest=None, alter_config=None):
    with tarfile.open(fileobj=io.BytesIO(archive_raw), mode="r:") as outer:
        bodies = {member.name: outer.extractfile(member).read()
                  for member in outer if member.isfile()}
    manifest = json.loads(bodies.pop("manifest.json"))
    config_name = manifest[0]["Config"]
    config = json.loads(bodies.pop(config_name))
    layer_name = f"{len(manifest[0]['Layers'])}/layer.tar"
    manifest[0]["Layers"].append(layer_name)
    decoded = gzip.decompress(layer_raw) if layer_raw.startswith(b"\x1f\x8b") else layer_raw
    config["rootfs"]["diff_ids"].append("sha256:" + reader.digest(decoded))
    if alter_manifest:
        alter_manifest(manifest)
    if alter_config:
        alter_config(config)
    bodies[layer_name] = layer_raw
    config_raw = json.dumps(config).encode()
    bodies[config_name] = config_raw
    bodies["manifest.json"] = json.dumps(manifest).encode()
    return tar_bytes(bodies), "sha256:" + reader.digest(config_raw)


def duplicate_tar(name):
    result = io.BytesIO()
    with tarfile.open(fileobj=result, mode="w") as archive:
        for _ in range(2):
            item = tarfile.TarInfo(name.lstrip("/"))
            item.size = 1
            archive.addfile(item, io.BytesIO(b"x"))
    return result.getvalue()


class IndependentArchiveTargetReaderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.archive = Path(self.temp.name) / "image.tar"
        self.raw, self.image_id = fixture(revision=REVISION)
        self.archive.write_bytes(self.raw)

    def inspect(self, raw=None, image_id=None):
        raw = self.raw if raw is None else raw
        self.archive.write_bytes(raw)
        qualified = {"schema": "pamolive.qualified-image/1",
                     "source": "https://github.com/pamolive/PamOlive-Platform",
                     "revision": REVISION, "platform": "linux/amd64",
                     "image_id": image_id or self.image_id,
                     "archive_sha256": reader.digest(raw)}
        return reader.inspect(self.archive, qualified, REVISION)

    def test_reads_four_objects_without_granting_authority(self):
        result = self.inspect()
        self.assertEqual(set(result["objects"]), set(reader.TARGETS))
        self.assertEqual(result["objects"]["runtime.deb"]["path"], TARGET)
        self.assertTrue(result["separate_application_layer_reader"])
        for field in ("independent_tar_implementation", "independent_runner_or_transport",
                      "second_pass_receipt_verified",
                      "source_to_binary_proved", "product_qualified",
                      "publication_authorized"):
            self.assertFalse(result[field])

    def test_configuration_and_layer_order_are_bound(self):
        with self.assertRaisesRegex(ValueError, "target_reader_config_hash"):
            self.inspect(image_id="sha256:" + "0" * 64)
        extra, image_id = append_layer(self.raw, tar_bytes({"note": b"one"}),
            alter_manifest=lambda manifest: manifest[0]["Layers"].reverse())
        with self.assertRaisesRegex(ValueError, "target_reader_diff_id"):
            self.inspect(extra, image_id)

    def test_whiteout_and_opaque_parent_mask_lower_target(self):
        parent = TARGET.rsplit("/", 1)[0]
        for whiteout in (parent + "/.wh." + TARGET.rsplit("/", 1)[-1],
                         parent + "/.wh..wh..opq"):
            with self.subTest(whiteout=whiteout):
                raw, image_id = append_layer(self.raw, tar_bytes({whiteout: b""}))
                with self.assertRaisesRegex(ValueError, "target_reader_target_missing"):
                    self.inspect(raw, image_id)

    def test_same_layer_write_survives_whiteout_independent_of_tar_order(self):
        whiteout = TARGET.rsplit("/", 1)[0] + "/.wh." + TARGET.rsplit("/", 1)[-1]
        for files in ({TARGET: b"new", whiteout: b""},
                      {whiteout: b"", TARGET: b"new"}):
            raw, image_id = append_layer(self.raw, tar_bytes(files))
            result = self.inspect(raw, image_id)
            self.assertEqual(result["objects"]["runtime.deb"]["sha256"],
                             reader.digest(b"new"))

    def test_compressed_layer_uses_uncompressed_diff_id(self):
        raw, image_id = append_layer(self.raw, gzip.compress(tar_bytes({TARGET: b"z"})))
        result = self.inspect(raw, image_id)
        self.assertEqual(result["objects"]["runtime.deb"]["sha256"],
                         reader.digest(b"z"))

    def test_target_or_ancestor_links_are_refused(self):
        for altered in (
            lambda files: files.__setitem__(TARGET, ("symlink", "attacker")),
            lambda files: files.__setitem__(
                "/usr/share/pamolive/expat4/packages/runtime", ("symlink", "attacker")),
        ):
            raw, image_id = fixture(revision=REVISION, mutate_files=altered)
            with self.assertRaisesRegex(
                ValueError, "target_reader_(target_type|ambiguous_ancestor)"
            ):
                self.inspect(raw, image_id)

    def test_duplicate_traversal_and_truncated_layer_are_refused(self):
        for layer, reason in (
            (duplicate_tar(TARGET), "target_reader_duplicate_path"),
            (tar_bytes({"../escape": b"x"}), "target_reader_path"),
            (tar_bytes({"usr/share/.wh.": b""}), "target_reader_whiteout_name"),
            (tar_bytes({"note": b"x"})[:1024], "target_reader_layer_truncated"),
            (tar_bytes({"note": b"x"}) + b"X" * 512 + bytes(1024),
             "target_reader_layer_suffix"),
        ):
            with self.subTest(reason=reason):
                raw, image_id = append_layer(self.raw, layer)
                with self.assertRaisesRegex(ValueError, reason):
                    self.inspect(raw, image_id)

    def test_archive_byte_mutation_is_refused(self):
        qualified = {"schema": "pamolive.qualified-image/1",
                     "source": "https://github.com/pamolive/PamOlive-Platform",
                     "revision": REVISION, "platform": "linux/amd64",
                     "image_id": self.image_id,
                     "archive_sha256": reader.digest(self.raw)}
        self.archive.write_bytes(self.raw[:-1] + b"X")
        with self.assertRaisesRegex(ValueError, "target_reader_archive_hash"):
            reader.inspect(self.archive, qualified, REVISION)

    def test_outer_archive_suffix_after_tar_eof_is_refused(self):
        raw = self.raw + b"X" * 512 + bytes(1024)
        with self.assertRaisesRegex(ValueError, "target_reader_archive_suffix"):
            self.inspect(raw)

    def test_cli_compares_exported_bodies_and_refuses_substitution(self):
        result = self.inspect()
        root = Path(self.temp.name)
        qualified = root / "qualified.json"
        qualified.write_text(json.dumps({
            "schema": "pamolive.qualified-image/1", "revision": REVISION,
            "source": "https://github.com/pamolive/PamOlive-Platform",
            "platform": "linux/amd64", "image_id": self.image_id,
            "archive_sha256": reader.digest(self.raw),
        }))
        export = root / "expat-product-bytes"
        export.mkdir()
        manifest = export / "manifest.json"
        bodies = {
            "runtime.deb": SYNTHETIC_PACKAGES["libexpat1"],
            "sdk.deb": SYNTHETIC_PACKAGES["libexpat1-dev"],
            "libexpat.so.1.13.1": elf(b"libexpat.so.1"),
            "libexpatw.so.1.13.1": elf(b"libexpatw.so.1"),
        }
        for name, body in bodies.items():
            (export / name).write_bytes(body)
        (export / "second-pass.json").write_text("{}")
        exported = {
            "schema": "pamolive.expat-product-byte-export/1",
            "revision": REVISION, "image_id": self.image_id,
            "archive_sha256_claimed_by_ci": reader.digest(self.raw),
            "members": [dict(name=name, source_path=row["path"],
                             bytes=row["bytes"], sha256=row["sha256"])
                        for name, row in result["objects"].items()],
        }
        manifest.write_text(json.dumps(exported))
        output = root / "output.json"
        args = ["--archive", str(self.archive), "--qualified-report", str(qualified),
                "--export-dir", str(export), "--revision", REVISION,
                "--output", str(output)]
        reader.main(args)
        self.assertTrue(json.loads(output.read_text())["four_exported_bodies_equal"])
        exported["members"][0]["sha256"] = "0" * 64
        manifest.write_text(json.dumps(exported))
        with self.assertRaisesRegex(ValueError, "target_reader_export_byte_difference"):
            reader.main([*args[:-1], str(root / "rejected.json")])
        self.assertFalse((root / "rejected.json").exists())
        manifest.write_text(json.dumps({**exported, "members": [
            {**exported["members"][0], "sha256": result["objects"]["runtime.deb"]["sha256"]},
            *exported["members"][1:],
        ]}))
        (export / "runtime.deb").write_bytes(b"substituted")
        with self.assertRaisesRegex(ValueError, "target_reader_export_body_difference"):
            reader.main([*args[:-1], str(root / "rejected-body.json")])
        self.assertFalse((root / "rejected-body.json").exists())


if __name__ == "__main__":
    unittest.main()
