"""Adversarial checks for GitHub Expat/product artifact correlation."""

import copy
import io
import stat
import unittest
import warnings
import zipfile
from pathlib import Path

from deploy import expat_github_artifacts as target
from tests.test_expat_product_receipts import encoded, fixture

REVISION = "a" * 40
COMPARE_RUN_ID = 101
PRODUCT_RUN_ID = 202
REPO_ID = 303


def archive(files):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as zipped:
        for name, body in files:
            zipped.writestr(name, body)
    return output.getvalue()


def inputs(branch="main"):
    compare, image, policy = fixture()
    compare["run_id"] = COMPARE_RUN_ID
    compare["run_attempt"] = 1
    compare_zip = archive([(target.COMPARE_MEMBER, encoded(compare))])
    product_zip = archive([
        (target.PRODUCT_MEMBERS[0], encoded(image)),
        (target.PRODUCT_MEMBERS[1], encoded(policy)),
    ])
    repo = {"full_name": target.REPOSITORY, "id": REPO_ID}
    comparison = {
        "id": COMPARE_RUN_ID, "head_sha": REVISION, "head_branch": branch,
        "repository": repo, "status": "completed", "conclusion": "success",
        "run_attempt": 1, "event": "workflow_dispatch",
        "path": target.COMPARE_WORKFLOW,
    }
    product = {
        "id": PRODUCT_RUN_ID, "head_sha": REVISION, "head_branch": branch,
        "repository": repo, "status": "completed", "conclusion": "failure",
        "run_attempt": 1, "event": "push", "path": target.PRODUCT_WORKFLOW,
    }

    def listing(run, body, name, artifact_id):
        return {"total_count": 1, "artifacts": [{
            "id": artifact_id, "name": name, "expired": False,
            "size_in_bytes": len(body), "digest": "sha256:" + target.digest(body),
            "workflow_run": {
                "id": run["id"], "head_sha": REVISION,
                "head_branch": branch, "repository_id": REPO_ID,
                "head_repository_id": REPO_ID,
            },
        }]}

    compare_name = f"expat4-byte-compare-{REVISION}-{COMPARE_RUN_ID}-1"
    product_name = f"pamolive-image-security-{PRODUCT_RUN_ID}-1"
    return [comparison, product,
            listing(comparison, compare_zip, compare_name, 401),
            listing(product, product_zip, product_name, 402),
            compare_zip, product_zip]


def check(rows, branch="main"):
    return target.correlate(*(encoded(value) for value in rows[:4]),
                            rows[4], rows[5], comparison_id=COMPARE_RUN_ID,
                            product_id=PRODUCT_RUN_ID, revision=REVISION,
                            branch=branch)


class ArtifactCorrelationTests(unittest.TestCase):
    def test_exact_run_and_artifacts_are_diagnostic_only(self):
        result = check(inputs())
        self.assertEqual(result["schema"],
                         "pamolive.expat-github-artifact-correlation/2")
        self.assertEqual(result["branch"], "main")
        self.assertTrue(result["run_metadata_correlated"])
        self.assertTrue(result["artifact_zip_digests_verified"])
        self.assertTrue(result["receipt_consistency_verified"])
        for name in ("oci_archive_reverified", "source_to_binary_proved",
                     "product_qualified", "publication_authorized"):
            self.assertFalse(result[name])

    def test_candidate_branch_requires_exact_run_and_artifact_identity(self):
        branch = "agent/expat-causal-proof-20261209"
        rows = inputs(branch)
        result = check(rows, branch=branch)
        self.assertEqual(result["branch"], branch)
        self.assertFalse(result["publication_authorized"])

        with self.assertRaisesRegex(ValueError, "github_run_identity"):
            check(rows)
        changed = inputs(branch)
        changed[1]["head_branch"] = "main"
        with self.assertRaisesRegex(ValueError, "github_run_identity"):
            check(changed, branch=branch)
        changed = inputs(branch)
        changed[2]["artifacts"][0]["workflow_run"]["head_branch"] = "main"
        with self.assertRaisesRegex(ValueError, "artifact_run_identity"):
            check(changed, branch=branch)
        with self.assertRaisesRegex(ValueError, "expected_branch"):
            check(rows, branch="agent/unreviewed")

    def test_candidate_v2_comparison_remains_non_authorizing(self):
        branch = "agent/expat-causal-proof-20261209"
        rows = inputs(branch)
        compare = fixture()[0]
        compare.update(run_id=COMPARE_RUN_ID, run_attempt=1,
                       schema="pamolive.expat-independent-byte-compare/2",
                       marked_package_payload_reverified=True)
        rows[4] = archive([(target.COMPARE_MEMBER, encoded(compare))])
        rows[2]["artifacts"][0].update(
            size_in_bytes=len(rows[4]), digest="sha256:" + target.digest(rows[4]))
        result = check(rows, branch=branch)
        self.assertEqual(result["schema"],
                         "pamolive.expat-github-artifact-correlation/3")
        self.assertTrue(result["receipt_consistency_verified"])
        self.assertTrue(result["marked_package_payload_reverified"])
        self.assertFalse(result["source_to_binary_proved"])
        self.assertFalse(result["publication_authorized"])

    def test_candidate_workflow_is_dispatch_only_without_attestation(self):
        workflow = (Path(__file__).resolve().parents[1]
                    / ".github/workflows/expat4-linux-qualification.yml")
        source = workflow.read_text(encoding="utf-8")
        branch = "refs/heads/agent/expat-causal-proof-20261209"
        self.assertEqual(source.count(branch + ":workflow_dispatch"), 3)
        self.assertEqual(source.count('"' + branch + '"'), 3)
        self.assertNotIn(branch + ":push", source)
        self.assertEqual(source.count('github.ref == \'refs/heads/main\''), 1)
        self.assertNotIn(branch, source.split("  expat4-attest-compare:", 1)[1])

    def test_mixed_revision_or_unfinished_run_refused(self):
        rows = inputs()
        rows[1]["head_sha"] = "b" * 40
        with self.assertRaisesRegex(ValueError, "github_run_identity"):
            check(rows)
        rows = inputs()
        rows[0]["status"] = "in_progress"
        with self.assertRaisesRegex(ValueError, "github_run_identity"):
            check(rows)
        rows = inputs()
        rows[1]["conclusion"] = "cancelled"
        with self.assertRaisesRegex(ValueError, "product_run_state"):
            check(rows)

    def test_wrong_workflow_event_or_repository_refused(self):
        rows = inputs()
        rows[0]["event"] = "pull_request"
        with self.assertRaisesRegex(ValueError, "comparison_run_state"):
            check(rows)
        rows = inputs()
        rows[1]["path"] = target.COMPARE_WORKFLOW
        with self.assertRaisesRegex(ValueError, "product_run_state"):
            check(rows)
        rows = inputs()
        rows[0]["repository"]["id"] = 999
        with self.assertRaisesRegex(ValueError, "artifact_run_identity"):
            check(rows)
        rows = inputs()
        rows[0]["repository"] = "invalid"
        with self.assertRaisesRegex(ValueError, "github_run_identity"):
            check(rows)

    def test_artifact_name_duplicate_or_wrong_run_refused(self):
        rows = inputs()
        rows[2]["artifacts"].append(copy.deepcopy(rows[2]["artifacts"][0]))
        rows[2]["total_count"] = 2
        with self.assertRaisesRegex(ValueError, "artifact_name_ambiguous"):
            check(rows)
        rows = inputs()
        rows[3]["artifacts"][0]["workflow_run"]["id"] = COMPARE_RUN_ID
        with self.assertRaisesRegex(ValueError, "artifact_run_identity"):
            check(rows)
        rows = inputs()
        rows[2]["total_count"] = 101
        with self.assertRaisesRegex(ValueError, "artifact_listing_incomplete"):
            check(rows)

    def test_zip_bytes_and_comparison_attempt_refused(self):
        rows = inputs()
        rows[4] += b"X"
        with self.assertRaisesRegex(ValueError, "artifact_zip_digest"):
            check(rows)
        rows = inputs()
        compare, _, _ = fixture()
        compare["run_id"] = COMPARE_RUN_ID
        compare["run_attempt"] = 2
        rows[4] = archive([(target.COMPARE_MEMBER, encoded(compare))])
        rows[2]["artifacts"][0]["size_in_bytes"] = len(rows[4])
        rows[2]["artifacts"][0]["digest"] = "sha256:" + target.digest(rows[4])
        with self.assertRaisesRegex(ValueError, "comparison_attempt_mismatch"):
            check(rows)

    def test_duplicate_traversal_and_symlink_members_refused(self):
        rows = inputs()
        original = zipfile.ZipFile(io.BytesIO(rows[4])).read(target.COMPARE_MEMBER)
        for extra in (
            (target.COMPARE_MEMBER, original),
            ("../escape", b"x"),
        ):
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                changed = archive([(target.COMPARE_MEMBER, original), extra])
            rows = inputs()
            rows[4] = changed
            rows[2]["artifacts"][0]["size_in_bytes"] = len(changed)
            rows[2]["artifacts"][0]["digest"] = "sha256:" + target.digest(changed)
            with self.assertRaisesRegex(ValueError, "zip_member_unsafe"):
                check(rows)
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w") as zipped:
            zipped.writestr(target.COMPARE_MEMBER, original)
            link = zipfile.ZipInfo("alias")
            link.create_system = 3
            link.external_attr = (stat.S_IFLNK | 0o777) << 16
            zipped.writestr(link, "compare.json")
        rows = inputs()
        rows[4] = output.getvalue()
        rows[2]["artifacts"][0]["size_in_bytes"] = len(rows[4])
        rows[2]["artifacts"][0]["digest"] = "sha256:" + target.digest(rows[4])
        with self.assertRaisesRegex(ValueError, "zip_member_unsafe"):
            check(rows)
        rows = inputs()
        changed = archive([(target.COMPARE_MEMBER, original), ("extra", b"x")])
        rows[4] = changed
        rows[2]["artifacts"][0]["size_in_bytes"] = len(changed)
        rows[2]["artifacts"][0]["digest"] = "sha256:" + target.digest(changed)
        with self.assertRaisesRegex(ValueError, "comparison_zip_namespace"):
            check(rows)

    def test_dangling_product_receipt_refused(self):
        rows = inputs()
        product = zipfile.ZipFile(io.BytesIO(rows[5]))
        changed = archive([(target.PRODUCT_MEMBERS[0],
                            product.read(target.PRODUCT_MEMBERS[0]))])
        rows[5] = changed
        rows[3]["artifacts"][0]["size_in_bytes"] = len(changed)
        rows[3]["artifacts"][0]["digest"] = "sha256:" + target.digest(changed)
        with self.assertRaisesRegex(ValueError, "zip_receipts_missing"):
            check(rows)

    def test_receipt_disguised_as_directory_or_non_object_refused(self):
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w") as zipped:
            item = zipfile.ZipInfo(target.COMPARE_MEMBER)
            item.create_system = 3
            item.external_attr = (stat.S_IFDIR | 0o755) << 16
            zipped.writestr(item, b"{}")
        rows = inputs()
        rows[4] = output.getvalue()
        rows[2]["artifacts"][0]["size_in_bytes"] = len(rows[4])
        rows[2]["artifacts"][0]["digest"] = "sha256:" + target.digest(rows[4])
        with self.assertRaisesRegex(ValueError, "zip_receipt_size"):
            check(rows)
        rows = inputs()
        changed = archive([(target.COMPARE_MEMBER, b"[]")])
        rows[4] = changed
        rows[2]["artifacts"][0]["size_in_bytes"] = len(changed)
        rows[2]["artifacts"][0]["digest"] = "sha256:" + target.digest(changed)
        with self.assertRaisesRegex(ValueError, "comparison_attempt_mismatch"):
            check(rows)


if __name__ == "__main__":
    unittest.main()
