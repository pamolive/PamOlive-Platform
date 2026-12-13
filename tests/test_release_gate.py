"""Adversarial result combinations for the required Platform check."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

from deploy.check_release_gate import evaluate

BASE = {
    "GITHUB_REPOSITORY": "pamolive/PamOlive-Platform",
    "GITHUB_EVENT_NAME": "pull_request",
    "GITHUB_REF": "refs/pull/157/merge",
    "GITHUB_BASE_REF": "main",
    "SECURITY_RESULT": "success",
    "POSTGRES_CONTAINER_RESULT": "success",
    "P2_INSTALLED_RESULT": "success",
    "READONLY_SOURCE_RESULT": "success",
    "P1G_HEADLESS_RESULT": "success",
}


class ReleaseGateTests(unittest.TestCase):
    def test_application_audit_still_refuses_after_image_scan(self):
        workflow = yaml.load(
            Path(".github/workflows/ci.yml").read_text(encoding="utf-8"),
            Loader=yaml.BaseLoader,
        )
        security = workflow["jobs"]["security"]["steps"]
        app_audit = next(step for step in security if step.get("name") ==
                         "Reject known vulnerabilities in the application lock")
        self.assertIn("python -m pip_audit --strict", app_audit["run"])

        steps = workflow["jobs"]["postgres-and-container"]["steps"]
        names = [step.get("name") for step in steps]
        native = steps[names.index(
            "Verify installed native binaries and bind the combined SBOM to the tested image"
        )]
        self.assertIn("application_audit_status=0", native["run"])
        self.assertIn("|| application_audit_status=$?", native["run"])
        self.assertIn('case "$application_audit_status" in', native["run"])
        self.assertIn('test -s "$proof/application.cdx.json"', native["run"])
        self.assertIn(
            "python -m deploy.check_application_sbom --lock requirements.lock",
            native["run"],
        )
        self.assertLess(
            names.index(
                "Scan the exact image, qualify native matching and enforce "
                "individually reviewed findings"
            ),
            names.index("Require clean application lock audit after the exact image scan"),
        )
        final_gate = steps[names.index(
            "Require clean application lock audit after the exact image scan"
        )]
        self.assertEqual(final_gate["if"], "always()")
        script = final_gate["run"].split("<<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "audit.exit"
            for content, accepted in ((b"0\n", True), (b"1\n", False),
                                      (b"2\n", False), (b"0\n1\n", False)):
                with self.subTest(content=content):
                    path.write_bytes(content)
                    result = subprocess.run(
                        [sys.executable, "-I", "-S", "-B", "-c", script, str(path)],
                        capture_output=True, check=False,
                    )
                    self.assertEqual(result.returncode == 0, accepted)
            path.unlink()
            result = subprocess.run(
                [sys.executable, "-I", "-S", "-B", "-c", script, str(path)],
                capture_output=True, check=False,
            )
            self.assertNotEqual(result.returncode, 0)

    def test_workflow_requires_all_jobs_and_runs_browser_for_main_pr(self):
        workflow = yaml.load(
            Path(".github/workflows/ci.yml").read_text(encoding="utf-8"),
            Loader=yaml.BaseLoader,
        )
        self.assertIn("edited", workflow["on"]["pull_request"]["types"])
        jobs = workflow["jobs"]
        gate = jobs["platform-release-gate"]
        # A diagnostic branch push shares the PR head SHA. GitHub treats skipped
        # checks as successful, so its skipped job must not have the required name.
        self.assertIn("github.base_ref == 'main'", gate["name"])
        self.assertIn("github.ref == 'refs/heads/main'", gate["name"])
        self.assertIn("'platform-release-gate'", gate["name"])
        self.assertIn("'platform-diagnostic-no-release-gate'", gate["name"])
        self.assertIn("always()", gate["if"])
        self.assertIn("github.base_ref == 'main'", gate["if"])
        self.assertIn("github.ref == 'refs/heads/main'", gate["if"])
        self.assertEqual(set(gate["needs"]), {
            "security", "postgres-and-container", "p2-installed-libraries",
            "p1g-headless", "readonly-source-contracts",
        })
        browser = jobs["p1g-headless"]["if"]
        self.assertIn("github.base_ref == 'main'", browser)
        self.assertIn("github.event.pull_request.head.repo.full_name == github.repository",
                      browser)
        steps = {step.get("name"): step for step in jobs["p1g-headless"]["steps"]}
        for name in (
            "Exercise synthetic browser SCIM membership, joiner, mover, "
            "cutover and refusal journeys",
            "Build the sealed production image for the disposable native SSH sidecar",
            "Exercise browser to WSS to a disposable SSH target",
            "Build and verify the sealed test-only RDP image",
            "Exercise browser to WSS to a disposable RDP target",
        ):
            with self.subTest(step=name):
                self.assertIn("github.base_ref == 'main'", steps[name]["if"])
        self.assertIn(
            "GITHUB_BASE_REF",
            steps["Probe absolute local APT cache with a public scriptless fixture"]["run"],
        )
        runner = Path("qualification/p1g_headless/run_lab.py").read_text(
            encoding="utf-8"
        )
        bootstrap = Path("qualification/p1g_headless/chrome_bootstrap.py").read_text(
            encoding="utf-8"
        )
        self.assertIn('"GITHUB_BASE_REF",', runner)
        self.assertIn("GITHUB_HEAD_REF,GITHUB_BASE_REF,", bootstrap)
        ssh_db = steps["Exercise browser to WSS to a disposable SSH target"]["env"][
            "PAMOLIVE_TEST_DATABASE_NAME"
        ]
        self.assertIn("github.base_ref == 'main'", ssh_db)
        self.assertIn(
            "github.event.pull_request.head.repo.full_name == github.repository",
            ssh_db,
        )
        self.assertIn("'test_pamolive_p1g_browser_ssh'", ssh_db)

    def test_complete_main_pull_request_passes(self):
        self.assertTrue(evaluate(BASE)["passed"])

    def test_exact_image_scan_failure_blocks_main(self):
        result = evaluate({**BASE, "POSTGRES_CONTAINER_RESULT": "failure"})
        self.assertEqual(result, {"passed": False, "reason": "required_job_incomplete"})

    def test_every_required_job_must_succeed(self):
        for name in ("SECURITY_RESULT", "P2_INSTALLED_RESULT",
                     "READONLY_SOURCE_RESULT"):
            for value in ("failure", "cancelled", "skipped"):
                with self.subTest(name=name, value=value):
                    self.assertFalse(evaluate({**BASE, name: value})["passed"])

    def test_main_pr_browser_cannot_be_skipped(self):
        self.assertEqual(
            evaluate({**BASE, "P1G_HEADLESS_RESULT": "skipped"}),
            {"passed": False, "reason": "main_browser_incomplete"},
        )

    def test_main_push_requires_browser(self):
        push = {**BASE, "GITHUB_EVENT_NAME": "push",
                "GITHUB_REF": "refs/heads/main", "GITHUB_BASE_REF": ""}
        self.assertTrue(evaluate(push)["passed"])
        self.assertFalse(evaluate({**push, "P1G_HEADLESS_RESULT": "skipped"})["passed"])

    def test_manual_main_run_cannot_replace_browser_qualification(self):
        manual = {**BASE, "GITHUB_EVENT_NAME": "workflow_dispatch",
                  "GITHUB_REF": "refs/heads/main", "GITHUB_BASE_REF": "",
                  "P1G_HEADLESS_RESULT": "skipped"}
        self.assertEqual(evaluate(manual)["reason"], "not_main_candidate")

    def test_diagnostic_branch_is_not_a_main_candidate(self):
        branch = {**BASE, "GITHUB_EVENT_NAME": "push",
                  "GITHUB_REF": "refs/heads/agent/expat-causal-proof-20261209",
                  "GITHUB_BASE_REF": ""}
        self.assertEqual(
            evaluate({**branch, "P1G_HEADLESS_RESULT": "skipped"})["reason"],
            "not_main_candidate",
        )

    def test_missing_or_unrecognized_result_fails_closed(self):
        missing = dict(BASE)
        del missing["POSTGRES_CONTAINER_RESULT"]
        self.assertEqual(evaluate(missing)["reason"], "invalid_context")
        self.assertEqual(evaluate({**BASE, "SECURITY_RESULT": "neutral"})["reason"],
                         "invalid_context")

    def test_wrong_repository_fails_closed(self):
        self.assertFalse(evaluate({**BASE, "GITHUB_REPOSITORY": "attacker/fork"})[
            "passed"
        ])


if __name__ == "__main__":
    unittest.main()
