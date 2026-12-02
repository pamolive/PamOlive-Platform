"""Pure tests for the rebuilt native Python runtime contract."""

import csv
import io
import json
import tempfile
from pathlib import Path
from unittest import TestCase

from deploy import gcc_native_wheels as wheels
from deploy.qualify_image_scan import ArchiveFacts

ROOT = Path(__file__).resolve().parents[1]
BASE_LOCK = ROOT / "deploy/cryptography-shared/requirements-python-product-linux.lock"


def record_bytes(rows):
    stream = io.StringIO(newline="")
    csv.writer(stream).writerows(rows)
    return stream.getvalue().encode("utf-8")


class RebuiltNativeWheelsTests(TestCase):
    def setUp(self):
        self.baseline = BASE_LOCK.read_bytes()
        self.raw = (ROOT / wheels.PROFILE).read_bytes()
        self.profile = wheels.parse_profile(self.raw)

    def test_overlay_replaces_these_four_hashes_and_preserves_every_other_line(self):
        before = self.baseline.decode().splitlines()
        after = wheels.runtime_lock(self.baseline, self.profile).decode().splitlines()
        self.assertEqual(len(before), len(after))
        changes = {line.split("==")[0]: line for old, line in zip(before, after) if old != line}
        expected = {name: f"{name}=={row['version']} --hash=sha256:{row['wheel_sha256']}"
                    for name, row in self.profile.items()}
        self.assertEqual(changes, expected)
        with self.assertRaisesRegex(ValueError, "baseline Python product lock"):
            wheels.runtime_lock(self.baseline + b"\n", self.profile)

    def test_no_unknown_record_entries_and_only_generated_install_metadata_is_filtered(self):
        row = self.profile["cbor2"]
        name = row["record_path"].removeprefix(wheels.SITE)
        packaged = [[name, "", ""], ["cbor2/__init__.py", "sha256=abc", "1"]]
        original = wheels.packaged_record_sha(record_bytes(packaged), row)
        generated = [[name.removesuffix("RECORD") + "INSTALLER", "sha256=installer", "4"],
                     [name.removesuffix("RECORD") + "REQUESTED", "sha256=requested", "0"],
                     ["../../../bin/cbor2", "sha256=console", "400"]]
        self.assertEqual(wheels.packaged_record_sha(record_bytes(generated + packaged), row),
                         original)
        unexpected = [["../../../bin/another", "sha256=console", "400"]]
        self.assertNotEqual(wheels.packaged_record_sha(record_bytes(packaged + unexpected), row),
                            original)
        with self.assertRaisesRegex(ValueError, "duplicated"):
            wheels.packaged_record_sha(record_bytes(packaged + packaged), row)
        with self.assertRaisesRegex(ValueError, "RECORD CSV"):
            wheels.packaged_record_sha(b'"unterminated', row)

    def test_archive_must_contain_the_expected_groups_and_exact_native_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            path = repo / wheels.PROFILE
            path.parent.mkdir(parents=True)
            projection = {}
            entries = {}
            for name, row in self.profile.items():
                record = record_bytes([[row["record_path"].removeprefix(wheels.SITE), "", ""]])
                projection[row["record_path"]] = record
                row["record_sha256"] = wheels.packaged_record_sha(record, row)
                entries[row["native_path"]] = {"type": "elf", "class": 64, "machine": 62,
                                               "sha256": row["native_sha256"]}
            raw = json.dumps({"schema": wheels.SCHEMA, "projects": self.profile}).encode()
            path.write_bytes(raw)
            effective = wheels.runtime_lock(self.baseline, self.profile)
            projection.update({wheels.INSTALLED_PROFILE: raw, wheels.BASE_LOCK: self.baseline,
                               wheels.EFFECTIVE_LOCK: effective})
            attrs = {p: dict(wheels.FIXED_FILE)
                     for p in (wheels.INSTALLED_PROFILE, wheels.EFFECTIVE_LOCK)}
            facts = ArchiveFacts(set(projection) | set(entries), {}, entries=entries,
                                 captured=projection, attributes=attrs)
            result = wheels.inspect_facts(facts, repo)
            self.assertEqual(result["effective_lock_sha256"], wheels.sha(effective))

            original = projection.pop(wheels.EFFECTIVE_LOCK)
            with self.assertRaisesRegex(ValueError, "verified overlay"):
                wheels.inspect_facts(facts, repo)
            projection[wheels.EFFECTIVE_LOCK] = original

            target = self.profile["bcrypt"]["native_path"]
            entries[target]["sha256"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "Installed native wheel differs: bcrypt"):
                wheels.inspect_facts(facts, repo)
