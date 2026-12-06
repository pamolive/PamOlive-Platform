"""Pure source-candidate checks; no native build or image admission."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

import new_advisory_candidate as candidate
import source_audit
import test_models


class NewAdvisorySourceCandidateTests(unittest.TestCase):
    def test_exact_pinned_release_and_existing_local_patches_reach_candidate(self):
        files = candidate.pinned_inputs(test_models.MATERIALS)
        made = candidate.transform(files, candidate.capture_patches())
        self.assertEqual(set(made), set(candidate.FILE_PINS))
        for name, body in made.items():
            self.assertEqual(hashlib.sha256(body).hexdigest(),
                             candidate.FILE_PINS[name]["post_sha256"])
        self.assertEqual(hashlib.sha256(files["expat/tests/misc_tests.c"]).hexdigest(),
                         source_audit.FILE_PINS["expat/tests/misc_tests.c"]["post_sha256"])
        self.assertIn(b"nValueDefaultIndex", made["expat/lib/xmlparse.c"])
        self.assertIn(b"insideCdata", made["expat/lib/entities.h"])
        self.assertIn(b"test_misc_cdata_entity_suspend_malformed", made["expat/tests/misc_tests.c"])
        self.assertIn(b"test_many_implied_attributes_many_tags", made["expat/tests/basic_tests.c"])
        self.assertFalse(candidate.proof()["binary_built"])
        self.assertFalse(candidate.proof()["advisories_admitted"])
        self.assertFalse(candidate.proof()["product_qualified"])

    def test_changed_source_and_patches_fail_closed(self):
        files = candidate.pinned_inputs(test_models.MATERIALS)
        patches = candidate.capture_patches()
        for name in files:
            changed = dict(files)
            changed[name] += b"\nmutation\n"
            with self.subTest(source=name), self.assertRaisesRegex(
                ValueError, "candidate_source_preimage"
            ):
                candidate.transform(changed, patches)
        for name in patches:
            changed = dict(patches)
            changed[name] += b"\nmutation\n"
            with self.subTest(patch=name), self.assertRaisesRegex(
                ValueError, "backport_patch_pin"
            ):
                candidate.transform(files, changed)
        with self.assertRaisesRegex(ValueError, "backport_patch_closure"):
            candidate.transform(files, {name: raw for name, raw in patches.items()
                                        if name != "CVE-2026-141596.patch"})

    def test_stage_order_and_intermediate_image_are_mandatory(self):
        files = candidate.pinned_inputs(test_models.MATERIALS)
        patches = candidate.capture_patches()
        reordered = (candidate.PATCH_STEPS[1], candidate.PATCH_STEPS[0],
                     candidate.PATCH_STEPS[2])
        with self.assertRaisesRegex(ValueError, "backport_step_preimage"):
            source_audit.transform_pinned_sequence(files, patches, reordered)
        tampered = [dict(candidate.PATCH_STEPS[0]), *candidate.PATCH_STEPS[1:]]
        first = tampered[0]
        first["files"] = {"expat/lib/xmlparse.c":
                          first["files"]["expat/lib/xmlparse.c"] |
                          {"post_sha256": "0" * 64}}
        with self.assertRaisesRegex(ValueError, "backport_step_postimage"):
            source_audit.transform_pinned_sequence(files, patches, tampered)

    def test_rebased_upstream_regressions_are_registered_once_and_lf(self):
        made = candidate.transform(candidate.pinned_inputs(test_models.MATERIALS),
                                   candidate.capture_patches())
        for name, body in made.items():
            with self.subTest(source=name):
                self.assertNotIn(b"\r\n", body)
        basic = made["expat/tests/basic_tests.c"]
        self.assertEqual(basic.count(
            b"tcase_add_test(tc_basic, test_many_implied_attributes_many_tags);"), 1)
        misc = made["expat/tests/misc_tests.c"]
        for case in (b"test_misc_cdata_entity_suspend_wellformed",
                     b"test_misc_cdata_entity_suspend_malformed"):
            self.assertEqual(misc.count(b"START_TEST(" + case + b")"), 1)
            self.assertEqual(misc.count(b"tcase_add_test(tc_misc, " + case + b");"), 1)

    def test_exact_files_are_applied_in_both_source_layouts(self):
        original = candidate.pinned_inputs(test_models.MATERIALS)
        expected = candidate.transform(original, candidate.capture_patches())
        for debian in (False, True):
            with self.subTest(debian=debian), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                for name, body in original.items():
                    path = root / (name if debian else name.removeprefix("expat/"))
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(body)
                receipt = root / "recent.json"
                value = candidate.apply_backports(root, receipt, debian=debian)
                self.assertEqual(value, candidate.proof())
                self.assertEqual(
                    json.dumps(json.loads(receipt.read_bytes()), sort_keys=True),
                    json.dumps(value, sort_keys=True),
                )
                for name, body in expected.items():
                    path = root / (name if debian else name.removeprefix("expat/"))
                    self.assertEqual(path.read_bytes(), body)
                with self.assertRaisesRegex(ValueError, "candidate_source_preimage"):
                    candidate.apply_backports(root, root / "second.json", debian=debian)
                self.assertFalse((root / "second.json").exists())


if __name__ == "__main__":
    unittest.main()
