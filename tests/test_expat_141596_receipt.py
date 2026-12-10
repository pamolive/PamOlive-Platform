"""Negative contracts for the non-authorizing Expat CDATA observation."""

import copy
import unittest
from pathlib import Path

from deploy import expat_141596_receipt as receipt

REVISION = "a" * 40
IMAGE = "sha256:" + "b" * 64
ARCHIVE = "c" * 64


def fixtures():
    qualified = {"revision": REVISION, "image_id": IMAGE, "archive_sha256": ARCHIVE}
    expat = {
        "image_id": IMAGE,
        "archive_sha256": ARCHIVE,
        "product_qualified": False,
        "payload_binding": {
            "libraries": {"libexpat.so.1": "d" * 64, "libexpatw.so.1": "e" * 64}
        },
    }
    observations = {
        mode: {"library": path, **copy.deepcopy(receipt.EXPECTED)}
        for mode, (_, path) in receipt.ELF.items()
    }
    libraries = {
        mode: {"claim": path, "realpath": path, "sha256": digest}
        for mode, (_, path), digest in zip(
            receipt.ELF, receipt.ELF.values(), ("d" * 64, "e" * 64)
        )
    }
    harnesses = {"narrow": "f" * 64, "wide": "0" * 64}
    return qualified, expat, observations, libraries, harnesses


class ReceiptTests(unittest.TestCase):
    def test_exact_image_step_precedes_unchanged_scan_gate(self):
        root = Path(__file__).resolve().parents[1]
        workflow = (root / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
        self.assertLess(
            workflow.index("Cross-check Expat bytes through a stopped Docker Engine container"),
            workflow.index("Observe CVE-2026-141596 CDATA semantics on the exact image"),
        )
        self.assertLess(
            workflow.index("Observe CVE-2026-141596 CDATA semantics on the exact image"),
            workflow.index("Scan the exact image, qualify native matching"),
        )
        for marker in (
            "verified-loaded-id", "--revision \"$GITHUB_SHA\"",
            "--entrypoint /app/expat-141596 \"$image_ref\"",
            "--network none", "--read-only", "--cap-drop ALL",
            "--output \"$observations/receipt.json\"",
        ):
            self.assertIn(marker, workflow)
        self.assertIn("FROM guacd-builder AS native-test-builder", dockerfile)
        self.assertIn("-DXML_UNICODE", dockerfile)
        self.assertIn("-lexpatw -ldl", dockerfile)

    def report(self, fixture=None):
        return receipt.validate(
            *(fixtures() if fixture is None else fixture),
            revision=REVISION,
            run_id=123,
            attempt=1,
        )

    def test_exact_cases_bound_to_image_but_never_authorize(self):
        result = self.report()
        self.assertTrue(result["semantic_case_observed"])
        for name in (
            "source_to_binary_proved", "product_qualified", "authorizes_exception",
            "publication_authorized",
        ):
            self.assertFalse(result[name])
        self.assertEqual(result["archive_sha256"], ARCHIVE)
        self.assertEqual(set(result["observations"]), {"narrow", "wide"})

    def test_rejects_divergent_callback_or_skip(self):
        for field, altered in (
            ("text", "abZ"), ("status", "skipped"),
            ("error", "unclosed_cdata_section"),
        ):
            with self.subTest(field=field):
                fixture = fixtures()
                fixture[2]["wide"]["wellformed"][field] = altered
                with self.assertRaises(ValueError):
                    self.report(fixture)

    def test_rejects_missing_case_and_extra_authority(self):
        for key in ("malformed", "library"):
            fixture = fixtures()
            del fixture[2]["narrow"][key]
            with self.assertRaises(ValueError):
                self.report(fixture)
        fixture = fixtures()
        fixture[2]["narrow"]["product_qualified"] = True
        with self.assertRaises(ValueError):
            self.report(fixture)

    def test_rejects_image_and_elf_mismatch(self):
        for index, key, value in (
            (0, "revision", "b" * 40),
            (1, "image_id", "sha256:" + "a" * 64),
            (1, "archive_sha256", "a" * 64),
        ):
            fixture = fixtures()
            fixture[index][key] = value
            with self.subTest(index=index, key=key), self.assertRaises(ValueError):
                self.report(fixture)
        fixture = fixtures()
        fixture[3]["narrow"]["sha256"] = "a" * 64
        with self.assertRaises(ValueError):
            self.report(fixture)

    def test_rejects_library_path_substitution(self):
        for key, path in (
            ("claim", "/tmp/libexpat.so.1"),
            ("realpath", "/tmp/libexpat.so.1"),
        ):
            fixture = fixtures()
            fixture[3]["narrow"][key] = path
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.report(fixture)

    def test_rejects_bogus_harness_or_promotion(self):
        fixture = fixtures()
        fixture[4]["wide"] = "bogus"
        with self.assertRaises(ValueError):
            self.report(fixture)
        fixture = fixtures()
        fixture[1]["product_qualified"] = True
        with self.assertRaises(ValueError):
            self.report(fixture)


if __name__ == "__main__":
    unittest.main()
