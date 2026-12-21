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

    def test_internal_main_pr_accepts_all_disposable_profiles_and_rejects_spoofs(self):
        candidate = {
            **self.environment(),
            "GITHUB_BASE_REF": "main",
            "GITHUB_HEAD_REF": "agent/ordinary-reviewed-change",
            "GITHUB_REF": "refs/pull/157/merge",
        }
        self.assertTrue(lab_support.is_main_target_pr(candidate))
        for flags, database in (
            ({"P1G_SCIM_DISPOSABLE": "1"}, "test_pamolive_p1g_browser_scim"),
            ({"P1G_RDP_DISPOSABLE": "1"}, "test_pamolive_p1g_browser_rdp"),
            ({"P1G_NATIVE_DISPOSABLE": "1"}, "test_pamolive_p1g_browser_ssh"),
            ({}, "test_pamolive_p1g_browser"),
        ):
            with self.subTest(database=database):
                row = {**candidate, "P1G_SCIM_DISPOSABLE": "0", **flags,
                       "PAMOLIVE_TEST_DATABASE_NAME": database}
                lab_support.guard(row, platform="linux", uid=1001)
        self.assertEqual(
            run_lab.test_database_name(native=True, main_target_pr=True),
            "test_pamolive_p1g_browser_ssh",
        )
        for override in (
            {"GITHUB_BASE_REF": "feature"},
            {"GITHUB_BASE_REF": ""},
            {"GITHUB_REF": "refs/heads/main"},
            {"GITHUB_REF": "refs/pull/157/head"},
            {"P1G_HEAD_REPOSITORY": "foreign/fork"},
            {"GITHUB_HEAD_REF": ""},
        ):
            with self.subTest(override=override):
                row = {**candidate, **override}
                self.assertFalse(lab_support.is_main_target_pr(row))
                with self.assertRaisesRegex(ValueError, "closed_event_ref_required"):
                    lab_support.guard(row, platform="linux", uid=1001)

    def test_exact_main_and_review_branch_use_only_disposable_profiles(self):
        main = {
            **self.environment(),
            "GITHUB_EVENT_NAME": "push",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_HEAD_REF": "",
        }
        review = {
            **self.environment(),
            "GITHUB_REF": "refs/pull/42/merge",
            "GITHUB_HEAD_REF": lab_support.MAIN_GATE_BRANCH,
        }
        for context in (main, review):
            for profile, database in (
                ({"P1G_SCIM_DISPOSABLE": "1"}, "test_pamolive_p1g_browser_scim"),
                ({"P1G_RDP_DISPOSABLE": "1"}, "test_pamolive_p1g_browser_rdp"),
                ({"P1G_NATIVE_DISPOSABLE": "1"}, "test_pamolive_p1g_browser_ssh"),
                ({}, "test_pamolive_p1g_browser"),
            ):
                env = {
                    **context,
                    "P1G_SCIM_DISPOSABLE": "0",
                    **profile,
                    "PAMOLIVE_TEST_DATABASE_NAME": database,
                }
                with self.subTest(context=context["GITHUB_EVENT_NAME"], database=database):
                    lab_support.guard(env, platform="linux", uid=1001)
                    with self.assertRaises(ValueError):
                        lab_support.guard(
                            {
                                **env,
                                "PAMOLIVE_TEST_DATABASE_NAME": "test_pamolive_p1g_browser_wrong",
                            },
                            platform="linux",
                            uid=1001,
                        )
                    with self.assertRaises(ValueError):
                        lab_support.guard(
                            {**env, "P1G_HEAD_REPOSITORY": "foreign/fork"},
                            platform="linux",
                            uid=1001,
                        )
        self.assertEqual(
            run_lab.test_database_name(native=True, main_push=True),
            "test_pamolive_p1g_browser_ssh",
        )
        self.assertEqual(
            run_lab.test_database_name(native=True, head_ref=lab_support.MAIN_GATE_BRANCH),
            "test_pamolive_p1g_browser_ssh",
        )

    def test_mandate_review_branch_is_internal_merge_ref_with_separate_databases(self):
        review = {
            **self.environment(),
            "GITHUB_REF": "refs/pull/124/merge",
            "GITHUB_HEAD_REF": lab_support.MANDATE_REVIEW_BRANCH,
            "P1G_SCIM_DISPOSABLE": "0",
        }
        for profile, database in (
            ({}, "test_pamolive_p1g_browser"),
            ({"P1G_NATIVE_DISPOSABLE": "1"}, "test_pamolive_p1g_browser_ssh"),
            ({"P1G_RDP_DISPOSABLE": "1"}, "test_pamolive_p1g_browser_rdp"),
        ):
            env = {**review, **profile, "PAMOLIVE_TEST_DATABASE_NAME": database}
            with self.subTest(database=database):
                lab_support.guard(env, platform="linux", uid=1001)
                for override in (
                    {"GITHUB_REF": "refs/heads/main"},
                    {"P1G_HEAD_REPOSITORY": "foreign/fork"},
                    {"PAMOLIVE_TEST_DATABASE_NAME": "test_pamolive_p1g_browser_wrong"},
                ):
                    with self.assertRaises(ValueError):
                        lab_support.guard({**env, **override}, platform="linux", uid=1001)
        self.assertEqual(
            run_lab.test_database_name(
                native=True, head_ref=lab_support.MANDATE_REVIEW_BRANCH
            ),
            "test_pamolive_p1g_browser_ssh",
        )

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

    def test_decision_branch_requires_the_disposable_scim_database_and_same_repo(self):
        accepted = self.environment()
        accepted["GITHUB_HEAD_REF"] = lab_support.SCIM_DECISION_BRANCH
        lab_support.guard(accepted, platform="linux", uid=1001)
        for override in (
            {"PAMOLIVE_TEST_DATABASE_NAME": "test_pamolive_p1g_browser"},
            {"P1G_HEAD_REPOSITORY": "other/repository"},
            {"GITHUB_EVENT_NAME": "push"},
            {"P1G_RDP_DISPOSABLE": "1"},
        ):
            with self.subTest(override=override), self.assertRaises(ValueError):
                lab_support.guard({**accepted, **override}, platform="linux", uid=1001)

    def test_expiry_branch_requires_the_disposable_scim_database_and_same_repo(self):
        accepted = self.environment()
        accepted["GITHUB_HEAD_REF"] = lab_support.SCIM_EXPIRY_BRANCH
        lab_support.guard(accepted, platform="linux", uid=1001)
        for override in (
            {"PAMOLIVE_TEST_DATABASE_NAME": "test_pamolive_p1g_browser"},
            {"P1G_HEAD_REPOSITORY": "other/repository"},
            {"GITHUB_EVENT_NAME": "push"},
            {"P1G_RDP_DISPOSABLE": "1"},
        ):
            with self.subTest(override=override), self.assertRaises(ValueError):
                lab_support.guard({**accepted, **override}, platform="linux", uid=1001)

    def test_main_convergence_branch_requires_distinct_scim_ssh_and_rdp_databases(self):
        branch = lab_support.CONVERGENCE_REVIEW_BRANCH
        scim = {**self.environment(), "GITHUB_HEAD_REF": branch}
        lab_support.guard(scim, platform="linux", uid=1001)

        ssh = {**scim, "PAMOLIVE_TEST_DATABASE_NAME": "test_pamolive_p1g_browser_ssh",
               "P1G_NATIVE_DISPOSABLE": "1"}
        del ssh["P1G_SCIM_DISPOSABLE"]
        lab_support.guard(ssh, platform="linux", uid=1001)
        self.assertEqual(run_lab.test_database_name(native=True, head_ref=branch),
                         ssh["PAMOLIVE_TEST_DATABASE_NAME"])

        rdp = {**ssh, "PAMOLIVE_TEST_DATABASE_NAME": "test_pamolive_p1g_browser_rdp",
               "P1G_RDP_DISPOSABLE": "1"}
        lab_support.guard(rdp, platform="linux", uid=1001)
        for case in (scim, ssh, rdp):
            with self.subTest(database=case["PAMOLIVE_TEST_DATABASE_NAME"]):
                for override in (
                    {"P1G_HEAD_REPOSITORY": "other/repository"},
                    {"GITHUB_REPOSITORY": "other/repository"},
                    {"GITHUB_EVENT_NAME": "push"},
                    {"GITHUB_HEAD_REF": "agent/unreviewed-convergence"},
                    {"PAMOLIVE_TEST_DATABASE_NAME": "test_pamolive_p1g_browser"},
                ):
                    with self.subTest(override=override), self.assertRaises(ValueError):
                        lab_support.guard({**case, **override}, platform="linux", uid=1001)

    def test_cutover_native_ssh_requires_its_own_database_and_pr(self):
        accepted = self.environment()
        del accepted["P1G_SCIM_DISPOSABLE"]
        accepted.update(
            GITHUB_HEAD_REF=lab_support.SCIM_CUTOVER_BRANCH,
            P1G_NATIVE_DISPOSABLE="1",
            PAMOLIVE_TEST_DATABASE_NAME="test_pamolive_p1g_browser_ssh",
        )
        lab_support.guard(accepted, platform="linux", uid=1001)
        self.assertEqual(
            run_lab.test_database_name(native=True, head_ref=lab_support.SCIM_CUTOVER_BRANCH),
            accepted["PAMOLIVE_TEST_DATABASE_NAME"],
        )
        for override in (
            {"PAMOLIVE_TEST_DATABASE_NAME": "test_pamolive_p1g_browser"},
            {"PAMOLIVE_TEST_DATABASE_NAME": "test_pamolive_p1g_browser_scim"},
            {"PAMOLIVE_TEST_DATABASE_NAME": "test_pamolive_p1g_browser_rdp"},
            {"GITHUB_HEAD_REF": lab_support.SCIM_MOVER_BRANCH},
            {"GITHUB_EVENT_NAME": "push"},
            {"P1G_NATIVE_DISPOSABLE": "0"},
            {"P1G_SCIM_DISPOSABLE": "1"},
            {"P1G_RDP_DISPOSABLE": "1"},
            {"P1G_HEAD_REPOSITORY": "other/repository"},
        ):
            with self.subTest(override=override), self.assertRaises(ValueError):
                lab_support.guard({**accepted, **override}, platform="linux", uid=1001)
        self.assertEqual(
            run_lab.test_database_name(native=True, head_ref=lab_support.NATIVE_FLOW_BRANCH),
            "test_pamolive_p1g_browser",
        )

    def test_cutover_rdp_keeps_the_existing_rdp_database_and_guard(self):
        accepted = self.environment()
        del accepted["P1G_SCIM_DISPOSABLE"]
        accepted.update(
            GITHUB_HEAD_REF=lab_support.SCIM_CUTOVER_BRANCH,
            P1G_NATIVE_DISPOSABLE="1",
            P1G_RDP_DISPOSABLE="1",
            PAMOLIVE_TEST_DATABASE_NAME="test_pamolive_p1g_browser_rdp",
        )
        for branch in (lab_support.NATIVE_RDP_BRANCH, lab_support.SCIM_CUTOVER_BRANCH):
            with self.subTest(branch=branch):
                lab_support.guard(
                    {**accepted, "GITHUB_HEAD_REF": branch}, platform="linux", uid=1001
                )
                self.assertEqual(
                    run_lab.test_database_name(rdp=True, head_ref=branch),
                    accepted["PAMOLIVE_TEST_DATABASE_NAME"],
                )
        for override in (
            {"GITHUB_HEAD_REF": lab_support.SCIM_JOURNEY_BRANCH},
            {"PAMOLIVE_TEST_DATABASE_NAME": "test_pamolive_p1g_browser_ssh"},
            {"PAMOLIVE_TEST_DATABASE_NAME": "test_pamolive_p1g_browser"},
            {"GITHUB_EVENT_NAME": "push"},
            {"P1G_SCIM_DISPOSABLE": "1"},
            {"P1G_HEAD_REPOSITORY": "other/repository"},
        ):
            with self.subTest(override=override), self.assertRaises(ValueError):
                lab_support.guard({**accepted, **override}, platform="linux", uid=1001)

    def test_cutover_workflow_wires_scim_ssh_and_rdp_on_one_head(self):
        workflow = (Path(__file__).resolve().parents[2] / ".github/workflows/ci.yml").read_text(
            encoding="utf-8"
        )

        def step(name):
            start = workflow.index("      - name: " + name)
            end = workflow.find("      - name: ", start + 1)
            return workflow[start:] if end < 0 else workflow[start:end]

        cutover = "agent/p1g-browser-scim-cutover"
        scim_step = (
            "Exercise synthetic browser SCIM membership, joiner, mover, cutover "
            "and refusal journeys"
        )
        scim = step(scim_step)
        self.assertIn("github.head_ref == '" + cutover + "'", scim)
        self.assertIn("github.head_ref == '" + lab_support.SCIM_DECISION_BRANCH + "'", scim)
        self.assertIn("github.head_ref == '" + lab_support.SCIM_EXPIRY_BRANCH + "'", scim)
        self.assertIn("github.head_ref == '" + lab_support.CONVERGENCE_REVIEW_BRANCH + "'", scim)
        self.assertIn("PAMOLIVE_TEST_DATABASE_NAME: test_pamolive_p1g_browser_scim", scim)
        self.assertIn("run_lab.py\" --scim", scim)

        production = step("Build the sealed production image for the disposable native SSH sidecar")
        ssh = step("Exercise browser to WSS to a disposable SSH target")
        for body in (production, ssh):
            self.assertNotIn("github.head_ref != '" + cutover + "'", body)
            self.assertIn("github.head_ref != 'agent/p1g-browser-scim-mover'", body)
        self.assertIn("'test_pamolive_p1g_browser_ssh'", ssh)
        self.assertIn("github.head_ref == 'agent/p1fg-convergence-main'", ssh)
        self.assertIn("run_lab.py\" --native", ssh)

        rdp_image = step("Build and verify the sealed test-only RDP image")
        rdp = step("Exercise browser to WSS to a disposable RDP target")
        for body in (rdp_image, rdp):
            self.assertIn("github.head_ref == 'agent/p1g-native-browser-rdp'", body)
            self.assertIn("github.head_ref == '" + cutover + "'", body)
            self.assertIn(
                "github.head_ref == '" + lab_support.CONVERGENCE_REVIEW_BRANCH + "'", body
            )
            self.assertIn(
                "github.event.pull_request.head.repo.full_name == github.repository", body
            )
        self.assertIn("PAMOLIVE_TEST_DATABASE_NAME: test_pamolive_p1g_browser_rdp", rdp)
        self.assertIn("run_lab.py\" --rdp", rdp)

    def test_exact_main_workflow_runs_scim_ssh_and_rdp_with_reviewed_ref(self):
        workflow = (Path(__file__).resolve().parents[2] / ".github/workflows/ci.yml").read_text(
            encoding="utf-8"
        )
        job = workflow.split("  p1g-headless:\n", 1)[1].split("    runs-on:", 1)[0]
        self.assertIn("github.ref == 'refs/heads/main'", job)
        self.assertIn("github.head_ref == '" + lab_support.MAIN_GATE_BRANCH + "'", job)
        self.assertIn("github.head_ref == '" + lab_support.MANDATE_REVIEW_BRANCH + "'", job)
        self.assertIn("github.event.pull_request.head.repo.full_name == github.repository", job)

        def step(name):
            start = workflow.index("      - name: " + name)
            end = workflow.find("      - name: ", start + 1)
            return workflow[start:] if end < 0 else workflow[start:end]

        for name in (
            "Exercise synthetic browser SCIM membership, joiner, mover, cutover "
            "and refusal journeys",
            "Build and verify the sealed test-only RDP image",
            "Exercise browser to WSS to a disposable RDP target",
        ):
            body = step(name)
            self.assertIn("github.event_name == 'push' && github.ref == 'refs/heads/main'", body)
            self.assertIn("github.head_ref == '" + lab_support.MAIN_GATE_BRANCH + "'", body)
            self.assertIn(
                "github.event.pull_request.head.repo.full_name == github.repository", body
            )
        ssh = step("Exercise browser to WSS to a disposable SSH target")
        self.assertIn("github.ref == 'refs/heads/main'", ssh)
        self.assertIn("github.head_ref == '" + lab_support.MAIN_GATE_BRANCH + "'", ssh)
        self.assertIn("'test_pamolive_p1g_browser_ssh'", ssh)
        self.assertIn("github.head_ref == '" + lab_support.MANDATE_REVIEW_BRANCH + "'", ssh)
        for name in (
            "Build and verify the sealed test-only RDP image",
            "Exercise browser to WSS to a disposable RDP target",
        ):
            self.assertIn(
                "github.head_ref == '" + lab_support.MANDATE_REVIEW_BRANCH + "'",
                step(name),
            )

    def test_scim_report_and_paths_are_distinct(self):
        self.assertEqual(run_lab.expected_tests(scim=True), 6)
        self.assertEqual(run_lab.expected_tests(native=True), 5)
        self.assertEqual(run_lab.expected_tests(rdp=True), 2)
        self.assertEqual(run_lab.expected_tests(), 1)
        self.assertEqual(run_lab.worker_schema(native=True), "pamolive.p1g-native-browser-worker/5")
        self.assertEqual(run_lab.worker_schema(rdp=True), "pamolive.p1g-rdp-browser-worker/2")
        self.assertEqual(run_lab.test_database_name(), "test_pamolive_p1g_browser")
        self.assertEqual(run_lab.test_database_name(scim=True), "test_pamolive_p1g_browser_scim")
        self.assertEqual(run_lab.worker_schema(scim=True), "pamolive.p1g-scim-browser-worker/5")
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

    def test_scim_host_accepts_six_tests_and_refuses_five_or_overstated_scope(self):
        report = {
            "schema": run_lab.worker_schema(scim=True),
            "state": run_lab.success_state(scim=True),
            "tests": 6,
            "full_P1G_qualified": False,
        }
        self.assertTrue(run_lab.admitted_report(report, scim=True))
        self.assertFalse(run_lab.admitted_report({**report, "tests": 5}, scim=True))
        self.assertFalse(
            run_lab.admitted_report(
                {**report, "schema": "pamolive.p1g-scim-browser-worker/4"}, scim=True
            )
        )
        self.assertFalse(run_lab.admitted_report({**report, "full_P1G_qualified": True}, scim=True))
        self.assertFalse(run_lab.admitted_report(report, native=True))

    def test_scim_success_requires_all_six_independent_journeys(self):
        facts = {
            "single_intent_end_to_end": True,
            "synthetic_SCIM_add_remove_confirmed": True,
            "synthetic_SCIM_joiner_leaver_confirmed": True,
            "synthetic_SCIM_mover_confirmed": True,
            "synthetic_SCIM_cutover_confirmed": True,
            "synthetic_SCIM_explicit_deny_confirmed": True,
            "synthetic_SCIM_expired_vote_refused": True,
        }
        self.assertTrue(run_lab.scim_facts_complete(facts))
        for key in facts:
            for value in (None, False, 1, "true"):
                with self.subTest(key=key, value=value):
                    variant = {**facts, key: value}
                    self.assertFalse(run_lab.scim_facts_complete(variant))


if __name__ == "__main__":
    unittest.main()
