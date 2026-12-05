"""Pure checks for the disposable browser SCIM CI admission contract."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from qualification.p1g_headless import lab_support, run_lab


class SCIMLabWiringTests(unittest.TestCase):
    def environment(self):
        return {
            "GITHUB_ACTIONS": "true",
            "PAMOLIVE_P1G_DISPOSABLE": "1",
            "GITHUB_REPOSITORY": "pamolive/PamOlive-Platform",
            "GITHUB_EVENT_NAME": "pull_request",
            "GITHUB_HEAD_REF": lab_support.SCIM_JOURNEY_BRANCH,
            "P1G_HEAD_REPOSITORY": "pamolive/PamOlive-Platform",
            "GITHUB_SHA": "a" * 40,
            "GITHUB_RUN_ID": "123",
            "GITHUB_RUN_ATTEMPT": "1",
            "DATABASE_URL": (
                "postgresql://p1g:x@127.0.0.1:15432/pamolive_p1g"  # pragma: allowlist secret
            ),
            "PAMOLIVE_TEST_DATABASE_NAME": "test_pamolive_p1g_browser_scim",
            "P1G_SCIM_DISPOSABLE": "1",
        }

    def test_scim_requires_same_repository_pr_and_its_own_database(self):
        accepted = self.environment()
        lab_support.guard(accepted, platform="linux", uid=1001)
        for override in (
            {"P1G_HEAD_REPOSITORY": "other/repository"},
            {"GITHUB_HEAD_REF": lab_support.NATIVE_RDP_BRANCH},
            {"GITHUB_EVENT_NAME": "push"},
            {"PAMOLIVE_TEST_DATABASE_NAME": "test_pamolive_p1g_browser"},
            {"P1G_RDP_DISPOSABLE": "1"},
        ):
            with self.subTest(override=override), self.assertRaises(ValueError):
                lab_support.guard({**accepted, **override}, platform="linux", uid=1001)

    def test_existing_browser_database_remains_valid_without_scim_flag(self):
        existing = self.environment()
        del existing["P1G_SCIM_DISPOSABLE"]
        existing["PAMOLIVE_TEST_DATABASE_NAME"] = "test_pamolive_p1g_browser"
        lab_support.guard(existing, platform="linux", uid=1001)

    def test_scim_report_and_paths_are_distinct(self):
        self.assertEqual(
            run_lab.worker_schema(scim=True), "pamolive.p1g-scim-browser-worker/1"
        )
        self.assertEqual(
            run_lab.success_state(scim=True), "OBSERVED_SYNTHETIC_SCIM_BROWSER_JOURNEY"
        )
        with tempfile.TemporaryDirectory() as root:
            with patch.dict(
                "os.environ",
                {"RUNNER_TEMP": root, "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1"},
            ):
                private, public = run_lab.paths(scim=True)
        self.assertEqual(private, Path(root) / "p1g-private-scim-123-1")
        self.assertEqual(public, Path(root) / "p1g-headless-scim-123-1")

    def test_scim_success_requires_both_exact_observed_facts(self):
        self.assertTrue(
            run_lab.scim_facts_complete(
                {
                    "single_intent_end_to_end": True,
                    "synthetic_SCIM_add_remove_confirmed": True,
                }
            )
        )
        for facts in (
            {},
            {"single_intent_end_to_end": True},
            {"synthetic_SCIM_add_remove_confirmed": True},
            {"single_intent_end_to_end": 1, "synthetic_SCIM_add_remove_confirmed": True},
            {"single_intent_end_to_end": True, "synthetic_SCIM_add_remove_confirmed": "true"},
        ):
            with self.subTest(facts=facts):
                self.assertFalse(run_lab.scim_facts_complete(facts))


if __name__ == "__main__":
    unittest.main()
