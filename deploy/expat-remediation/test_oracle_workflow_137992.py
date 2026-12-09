"""Pure source and isolation gates for the dedicated Linux oracle workflow."""

import hashlib
import re
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
WORKFLOW = ROOT / ".github/workflows/expat-137992-native-oracle.yml"
MANIFEST = HERE / "oracle-137992-source-checksums.sha256"
EXPECTED = {
    "deploy/expat-remediation/cap_host_log_137992.py",
    "deploy/expat-remediation/expat_137992_oracle.c",
    "deploy/expat-remediation/oracle_137992.py",
    "deploy/expat-remediation/oracle_export_137992.py",
    "deploy/expat-remediation/test_oracle_137992.py",
    "deploy/expat-remediation/test_oracle_export_137992.py",
    "deploy/expat-remediation/test_oracle_host_log_137992.py",
    "deploy/expat-remediation/test_oracle_workflow_137992.py",
    "docs/audit/expat-137992-native-oracle.md",
}


class OracleWorkflowTests(unittest.TestCase):
    def test_closed_pinned_new_source_manifest(self):
        rows = MANIFEST.read_text(encoding="ascii").splitlines()
        self.assertEqual(len(rows), len(EXPECTED))
        paths = set()
        for row in rows:
            match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._/-]+)", row)
            self.assertIsNotNone(match)
            digest, name = match.groups()
            self.assertNotIn(name, paths)
            paths.add(name)
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest)
        self.assertEqual(paths, EXPECTED)

    def test_workflow_closed_to_branch_push_and_main_dispatch(self):
        body = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("branches: [agent/expat137992-native-oracle]", body)
        self.assertIn("github.event_name == 'push' && github.ref == "
                      "'refs/heads/agent/expat137992-native-oracle'", body)
        self.assertIn("github.event_name == 'workflow_dispatch' && "
                      "github.ref == 'refs/heads/main'", body)
        self.assertIn("refs/heads/agent/expat137992-native-oracle:push|"
                      "refs/heads/main:workflow_dispatch", body)
        self.assertIn("*) exit 1 ;;", body)
        self.assertNotIn("pull_request:", body)
        self.assertNotIn("schedule:", body)
        self.assertIn("permissions:\n  contents: read", body)
        self.assertNotIn("contents: write", body)
        self.assertNotIn("docker push", body)
        self.assertNotIn("fixed_by_backport", body)
        self.assertIn("product_qualified=False", body)
        self.assertIn("advisory_admitted=False", body)
        self.assertIn("--target expat-prepared", body)
        self.assertIn("--network none", body)
        for control in ("--cap-drop ALL", "--security-opt no-new-privileges",
                        "--read-only", "--cpus 1", "--memory 2g",
                        "--memory-swap 2g", "--pids-limit 64",
                        "--tmpfs /oracle-output:size=128m,mode=0700,noexec,nosuid,nodev",
                        "--tmpfs /oracle-work:size=384m,mode=0700,exec,nosuid,nodev"):
            self.assertIn(control, body)
        self.assertNotIn("--tmpfs /oracle-output:size=512m", body)
        self.assertEqual(128 + 384, 512)
        self.assertIn("oracle_export_137992.py /oracle-output/run", body)
        self.assertNotIn("--mount ", body)

    def test_workflow_pins_both_manifests_and_immutable_context(self):
        body = WORKFLOW.read_text(encoding="utf-8")
        old = hashlib.sha256((HERE / "source-checksums.sha256").read_bytes()).hexdigest()
        new = hashlib.sha256(MANIFEST.read_bytes()).hexdigest()
        self.assertIn("SOURCE_LIST_SHA256: " + old, body)
        self.assertIn("ORACLE_LIST_SHA256: " + new, body)
        self.assertIn("build_context.py --revision \"$GITHUB_SHA\"", body)
        self.assertIn("sha256sum --check --strict "
                      "deploy/expat-remediation/oracle-137992-source-checksums.sha256", body)
        self.assertIn("--verify \"$EVIDENCE/public-evidence.tar\"", body)

    def test_host_diagnostic_streams_have_bounded_failure_paths(self):
        body = WORKFLOW.read_text(encoding="utf-8")
        for cap, name, status in (
            (65536, "pure.log", "pure-log-status.json"),
            (8388608, "prepared.log", "prepared-log-status.json"),
            (2097152, "native.stderr", "native-stderr-status.json"),
        ):
            with self.subTest(name=name):
                self.assertIn("cap_host_log_137992.py", body)
                self.assertIn(f'"$EVIDENCE/{name}" "$EVIDENCE/{status}" {cap}', body)
                self.assertIn("${{ env.EVIDENCE }}/" + name, body)
                self.assertIn("${{ env.EVIDENCE }}/" + status, body)
        self.assertIn("set -euo pipefail", body)
        self.assertIn("mkfifo -m 0600 \"$EVIDENCE/native.stderr.pipe\"", body)
        self.assertIn("wait \"$stderr_cap_pid\"", body)
        self.assertIn("test \"$status\" -eq 0", body)
        self.assertIn("test \"$stderr_status\" -eq 0", body)

    def test_native_failure_exports_only_bounded_H1_and_still_fails(self):
        body = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("oracle_137992.py /expat-materials /oracle-output/run "
                      "/oracle-work/run "
                      "|| oracle_status=$?", body)
        self.assertIn("oracle_export_137992.py --failure /oracle-output/run", body)
        self.assertIn('exit "$oracle_status"', body)
        self.assertIn('if test "$status" -ne 0 && test -s "$EVIDENCE/public-evidence.tar"', body)
        self.assertIn('--verify-failure "$EVIDENCE/public-evidence.tar"', body)
        self.assertIn("test \"$status\" -eq 0", body)
        for name in ("failure-verification.json", "failure-verification-status.json"):
            self.assertIn("${{ env.EVIDENCE }}/" + name, body)


if __name__ == "__main__":
    unittest.main()
