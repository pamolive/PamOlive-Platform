"""Synthetic negative tests; no GitHub account, signer or native compiler needed."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import attest_package_subjects as attester
import compare_independent as cmp
import verify_package_attestation as verifier
import verify_package_export as pkg
from test_compare_independent import IndependentComparisonTests, make_zip


class PackageSubjectAttestationTests(unittest.TestCase):
    def test_isolated_python_entrypoints_resolve_tracked_siblings(self):
        scripts = Path(__file__).resolve().parent
        for name, usage in (
            ("attest_package_subjects.py", "usage_attest_19_arguments"),
            ("verify_package_attestation.py", "usage_verified_json_predicate_package"),
        ):
            with self.subTest(script=name):
                result = subprocess.run(
                    [sys.executable, "-I", "-S", "-B", str(scripts / name)],
                    capture_output=True, text=True, check=False, timeout=10,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(usage, result.stderr)

    def setUp(self):
        fixture = IndependentComparisonTests("test_equal_but_never_product_qualified")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture = fixture
        for module in (attester, verifier):
            patcher = mock.patch.object(module, "PINS", pkg.PINS)
            patcher.start()
            self.addCleanup(patcher.stop)
        a, b = fixture.fixture()
        for rows in (a, b):
            receipt = json.loads(rows["run.json"])
            receipt["GITHUB_REF"] = "refs/heads/main"
            receipt["GITHUB_EVENT_NAME"] = "workflow_dispatch"
            rows["run.json"] = json.dumps(receipt).encode()
        self.first = make_zip(a)
        self.second = make_zip(b)
        self.first_digest = "sha256:" + pkg.digest(self.first)
        self.second_digest = "sha256:" + pkg.digest(self.second)
        self.first_meta = self.metadata(41, "expat4-r3-linux", self.first)
        self.second_meta = self.metadata(42, "expat4-independent", self.second)
        result = cmp.compare(
            self.first, self.second, self.first_meta, self.second_meta,
            first_id=41, first_digest=self.first_digest,
            second_id=42, second_digest=self.second_digest,
            sha=fixture.SHA, run_id=fixture.RUN, attempt=fixture.ATTEMPT,
            repository=attester.REPOSITORY, expected_ref="refs/heads/main",
            expected_event="workflow_dispatch", expected_context=fixture.context,
            expected_inputs=fixture.inputs, expected_toolchain=cmp.TOOLCHAIN_PIN,
        )
        self.compare = make_zip({"compare.json": json.dumps(result).encode()})
        self.compare_digest = "sha256:" + pkg.digest(self.compare)
        self.compare_meta = self.metadata(43, "expat4-byte-compare", self.compare)

    def metadata(self, identifier, job, raw):
        fixture = self.fixture
        return {
            "id": identifier,
            "name": f"{job}-{fixture.SHA}-{fixture.RUN}-{fixture.ATTEMPT}",
            "digest": "sha256:" + pkg.digest(raw),
            "expired": False,
            "size_in_bytes": len(raw),
            "workflow_run": {"id": fixture.RUN, "head_sha": fixture.SHA,
                             "head_branch": "main"},
        }

    def call(self, **changes):
        fixture = self.fixture
        values = dict(
            first_zip=self.first, second_zip=self.second,
            first_meta=self.first_meta, second_meta=self.second_meta,
            compare_zip=self.compare, compare_meta=self.compare_meta,
            first_id=41, first_digest=self.first_digest,
            second_id=42, second_digest=self.second_digest,
            compare_id=43, compare_digest=self.compare_digest,
            sha=fixture.SHA, run_id=fixture.RUN, attempt=fixture.ATTEMPT,
            repository=attester.REPOSITORY, ref="refs/heads/main",
            event="workflow_dispatch", context=fixture.context, inputs=fixture.inputs,
        )
        values.update(changes)
        return attester.artifacts(**values)

    def test_exact_package_subjects_remain_diagnostic(self):
        bodies, predicate = self.call()
        self.assertEqual(bodies, self.fixture.bodies)
        self.assertEqual([row["name"] for row in predicate["subjects"]], list(pkg.PINS))
        self.assertEqual([row["id"] for row in predicate["artifacts"]], [41, 42, 43])
        self.assertEqual(predicate["run_attempt"], 2)
        for field in ("source_to_binary_proved", "product_qualified", "fixed4_admitted",
                      "authorizes_exception", "publication_authorized"):
            self.assertIs(predicate[field], False)

    def test_wrong_scope_artifact_or_receipt_refused(self):
        for mutation in (
            {"ref": "refs/heads/agent/expat-deb-attestation"},
            {"event": "push"},
            {"sha": "b" * 40},
            {"run_id": 124},
            {"attempt": 3},
            {"repository": "attacker/PamOlive-Platform"},
            {"first_id": 43},
            {"first_digest": "sha256:" + "0" * 64},
            {"second_digest": "sha256:" + "0" * 64},
            {"compare_digest": "sha256:" + "0" * 64},
            {"compare_zip": make_zip({"compare.json": b"{}"})},
            {"compare_zip": make_zip({"compare.json": b"{}", "extra": b"x"})},
            {"compare_meta": {**self.compare_meta, "workflow_run": {
                **self.compare_meta["workflow_run"], "head_branch": "attacker"}}},
        ):
            with self.subTest(mutation=mutation), self.assertRaises((ValueError, KeyError)):
                self.call(**mutation)

    def fake_verified(self, predicate):
        fixture = self.fixture
        return json.dumps([{"verificationResult": {
            "statement": {
                "predicateType": attester.PREDICATE_TYPE,
                "predicate": predicate,
                "subject": [{"name": row["name"],
                             "digest": {"sha256": row["sha256"]}}
                            for row in predicate["subjects"]],
            },
            "signature": {"certificate": {
                "githubWorkflowRepository": attester.REPOSITORY,
                "githubWorkflowRef": "refs/heads/main",
                "githubWorkflowTrigger": "workflow_dispatch",
                "githubWorkflowSHA": fixture.SHA,
                "sourceRepositoryDigest": fixture.SHA,
                "sourceRepositoryRef": "refs/heads/main",
                "runInvocationURI": (
                    f"https://github.com/{attester.REPOSITORY}/actions/runs/"
                    f"{fixture.RUN}/attempts/{fixture.ATTEMPT}"),
                "buildConfigURI": (
                    f"https://github.com/{attester.REPOSITORY}/"
                    f"{attester.WORKFLOW}@refs/heads/main"),
            }},
        }}]).encode()

    def test_structural_verifier_requires_exact_signed_run_and_subjects(self):
        _, predicate = self.call()
        raw = self.fake_verified(predicate)
        for name in pkg.PINS:
            self.assertTrue(verifier.check(raw, predicate, package_name=name)["verified"])
        reversed_subjects = json.loads(raw)
        reversed_subjects[0]["verificationResult"]["statement"]["subject"].reverse()
        self.assertTrue(verifier.check(json.dumps(reversed_subjects).encode(), predicate,
                                       package_name=next(iter(pkg.PINS)))["verified"])
        forged = json.loads(raw)
        cases = [
            lambda x: x[0]["verificationResult"]["signature"]["certificate"].update(
                runInvocationURI="https://github.com/pamolive/PamOlive-Platform/actions/runs/123/attempts/1"),
            lambda x: x[0]["verificationResult"]["statement"]["subject"].pop(),
            lambda x: x[0]["verificationResult"]["statement"]["predicate"].update(
                product_qualified=True),
        ]
        for mutate in cases:
            changed = json.loads(raw)
            mutate(changed)
            with self.assertRaises(ValueError):
                verifier.check(json.dumps(changed).encode(), predicate,
                               package_name=next(iter(pkg.PINS)))
        self.assertEqual(len(forged), 1)

    @unittest.skipUnless(os.name == "posix", "directory-FD output requires Linux")
    def test_private_subject_files_are_fresh(self):
        bodies, predicate = self.call()
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root) / "subjects"
            attester.write_subjects(directory, bodies, predicate)
            self.assertEqual({path.name for path in directory.iterdir()},
                             set(pkg.PINS) | {"predicate.json"})
            for name in pkg.PINS:
                self.assertEqual((directory / name).read_bytes(), bodies[name])
            with self.assertRaises(ValueError):
                attester.write_subjects(directory, bodies, predicate)


if __name__ == "__main__":
    unittest.main()
