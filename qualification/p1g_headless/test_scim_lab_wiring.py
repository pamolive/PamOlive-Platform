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

    def test_joiner_branch_uses_the_same_disposable_scim_database(self):
        accepted = self.environment()
        accepted["GITHUB_HEAD_REF"] = lab_support.SCIM_JOINER_BRANCH
        lab_support.guard(accepted, platform="linux", uid=1001)
        accepted["PAMOLIVE_TEST_DATABASE_NAME"] = "test_pamolive_p1g_browser"
        with self.assertRaises(ValueError):
            lab_support.guard(accepted, platform="linux", uid=1001)

    def test_mover_branch_uses_the_same_disposable_scim_database(self):
        accepted = self.environment()
        accepted["GITHUB_HEAD_REF"] = lab_support.SCIM_MOVER_BRANCH
        lab_support.guard(accepted, platform="linux", uid=1001)
        for override in (
            {"PAMOLIVE_TEST_DATABASE_NAME": "test_pamolive_p1g_browser"},
            {"GITHUB_HEAD_REF": "agent/p1g-browser-scim-unreviewed"},
        ):
            with self.subTest(override=override), self.assertRaises(ValueError):
                lab_support.guard({**accepted, **override}, platform="linux", uid=1001)

    def test_cutover_branch_requires_the_same_disposable_scim_database(self):
        accepted = self.environment()
        accepted["GITHUB_HEAD_REF"] = lab_support.SCIM_CUTOVER_BRANCH
        lab_support.guard(accepted, platform="linux", uid=1001)
        for override in (
            {"PAMOLIVE_TEST_DATABASE_NAME": "test_pamolive_p1g_browser"},
            {"GITHUB_HEAD_REF": "agent/p1g-browser-scim-unreviewed"},
            {"GITHUB_EVENT_NAME": "push"},
        ):
            with self.subTest(override=override), self.assertRaises(ValueError):
                lab_support.guard({**accepted, **override}, platform="linux", uid=1001)

    def test_scim_report_and_paths_are_distinct(self):
        self.assertEqual(run_lab.expected_tests(scim=True), 4)
        self.assertEqual(run_lab.expected_tests(native=True), 4)
        self.assertEqual(run_lab.expected_tests(rdp=True), 1)
        self.assertEqual(run_lab.expected_tests(), 1)
        self.assertEqual(run_lab.worker_schema(scim=True), "pamolive.p1g-scim-browser-worker/4")
        self.assertEqual(
            run_lab.success_state(scim=True), "OBSERVED_SYNTHETIC_SCIM_BROWSER_JOURNEYS"
        )
        with tempfile.TemporaryDirectory() as root:
            with patch.dict(
                "os.environ",
                {"RUNNER_TEMP": root, "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1"},
            ):
                private, public = run_lab.paths(scim=True)
        self.assertEqual(private, Path(root) / "p1g-private-scim-123-1")
        self.assertEqual(public, Path(root) / "p1g-headless-scim-123-1")

    def test_scim_host_accepts_four_tests_and_refuses_three_or_overstated_scope(self):
        report = {
            "schema": run_lab.worker_schema(scim=True),
            "state": run_lab.success_state(scim=True),
            "tests": 4,
            "full_P1G_qualified": False,
        }
        self.assertTrue(run_lab.admitted_report(report, scim=True))
        self.assertFalse(run_lab.admitted_report({**report, "tests": 3}, scim=True))
        self.assertFalse(
            run_lab.admitted_report(
                {**report, "schema": "pamolive.p1g-scim-browser-worker/3"}, scim=True
            )
        )
        self.assertFalse(run_lab.admitted_report({**report, "full_P1G_qualified": True}, scim=True))
        self.assertFalse(run_lab.admitted_report(report, native=True))

    def test_scim_success_requires_all_four_independent_journeys(self):
        facts = {
            "single_intent_end_to_end": True,
            "synthetic_SCIM_add_remove_confirmed": True,
            "synthetic_SCIM_joiner_leaver_confirmed": True,
            "synthetic_SCIM_mover_confirmed": True,
            "synthetic_SCIM_cutover_confirmed": True,
        }
        self.assertTrue(run_lab.scim_facts_complete(facts))
        for key in facts:
            for value in (None, False, 1, "true"):
                with self.subTest(key=key, value=value):
                    variant = {**facts, key: value}
                    self.assertFalse(run_lab.scim_facts_complete(variant))


if __name__ == "__main__":
    unittest.main()
