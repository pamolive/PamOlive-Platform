"""Synthetic identity and artifact-boundary tests for three-run correlation."""

import copy
import io
import json
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path

from deploy import expat_three_run_evidence as target

REVISION = "a" * 40
PAIR_RUN_ID = 101
REPO_ID = 303


def pair_run():
    return {
        "id": PAIR_RUN_ID,
        "head_sha": REVISION,
        "head_branch": target.BRANCH,
        "repository": {"full_name": target.github.REPOSITORY, "id": REPO_ID},
        "status": "completed",
        "conclusion": "success",
        "event": "push",
        "path": target.PAIR_WORKFLOW,
        "run_attempt": 1,
    }


def zip_bytes(names):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, body in names:
            archive.writestr(name, body)
    return output.getvalue()


def pair_archive(extra=(), missing=()):
    members = [(name, b"sha256:" + b"b" * 64 + b"\n"
                if name == "image-id.txt" else b"synthetic")
               for name in target.PAIR_NAMES if name not in missing]
    return zip_bytes([*members, *extra])


def artifact(raw):
    return {"size_in_bytes": len(raw), "digest": "sha256:"
            + target.github.digest(raw)}


class ThreeRunEvidenceTests(unittest.TestCase):
    def test_pair_run_requires_exact_workflow_branch_revision_and_completion(self):
        valid = pair_run()
        self.assertEqual(target.pair_run_identity(
            source_json(valid), run_id=PAIR_RUN_ID, revision=REVISION,
        ), valid)
        for key, value in (
            ("event", "workflow_dispatch"),
            ("path", target.github.PRODUCT_WORKFLOW),
            ("head_branch", "main"),
            ("head_sha", "b" * 40),
            ("status", "in_progress"),
            ("conclusion", "failure"),
            ("run_attempt", 0),
        ):
            changed = copy.deepcopy(valid)
            changed[key] = value
            with self.subTest(key=key):
                with self.assertRaisesRegex(ValueError,
                                            "three_run_pair_identity"):
                    target.pair_run_identity(
                        source_json(changed), run_id=PAIR_RUN_ID,
                        revision=REVISION,
                    )
        changed = copy.deepcopy(valid)
        changed["repository"]["id"] = "303"
        with self.assertRaisesRegex(ValueError, "three_run_pair_identity"):
            target.pair_run_identity(
                source_json(changed), run_id=PAIR_RUN_ID, revision=REVISION,
            )

    def test_pair_zip_is_closed_and_bound_to_github_digest(self):
        raw = pair_archive()
        result = target.read_pair(raw, artifact(raw))
        self.assertEqual(set(result), set(target.PAIR_NAMES))
        with self.assertRaisesRegex(ValueError, "artifact_zip_digest"):
            target.read_pair(raw + b"X", artifact(raw))
        extra = pair_archive(extra=[("extra.txt", b"X")])
        with self.assertRaisesRegex(ValueError, "three_run_pair_namespace"):
            target.read_pair(extra, artifact(extra))
        missing = pair_archive(missing=["pair.json"])
        with self.assertRaisesRegex(ValueError, "zip_receipts_missing"):
            target.read_pair(missing, artifact(missing))

    def test_pair_zip_rejects_duplicate_and_unsafe_names(self):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            duplicate = pair_archive(extra=[("pair.json", b"replacement")])
        with self.assertRaisesRegex(ValueError, "zip_member_unsafe"):
            target.read_pair(duplicate, artifact(duplicate))
        traversal = pair_archive(extra=[("../escape", b"X")])
        with self.assertRaisesRegex(ValueError, "zip_member_unsafe"):
            target.read_pair(traversal, artifact(traversal))

    def test_pair_prepared_image_id_is_shape_only_not_product_identity(self):
        members = [(name, b"invalid\n" if name == "image-id.txt"
                    else b"synthetic") for name in target.PAIR_NAMES]
        raw = zip_bytes(members)
        with self.assertRaisesRegex(ValueError, "three_run_pair_prepared_image"):
            target.read_pair(raw, artifact(raw))

    def test_product_artifact_requires_external_tar_receipt(self):
        members = [(name, b"synthetic") for name in (
            *target.PRODUCT_NAMES, target.PRODUCT_CONTEXT,
        )]
        raw = zip_bytes(members)
        with self.assertRaisesRegex(ValueError, "zip_receipts_missing"):
            target.read_product(raw, artifact(raw))

    def test_external_tar_receipt_rejects_rebinding_and_false_authority(self):
        bodies = {
            target.PRODUCT_PREFIX + name: (name + "-body").encode()
            for name in target.TARGETS
        }
        comparison = {
            "image_id": "sha256:" + "b" * 64,
            "archive_sha256_claimed_by_product_receipt": "c" * 64,
        }
        receipt = {
            "schema": "pamolive.expat-external-tar-crosscheck/1",
            "revision": REVISION,
            "image_id": comparison["image_id"],
            "archive_sha256": comparison[
                "archive_sha256_claimed_by_product_receipt"
            ],
            "tar_implementation": "tar (GNU tar) synthetic",
            "objects": {
                name: {
                    "path": path,
                    "bytes": len(bodies[target.PRODUCT_PREFIX + name]),
                    "sha256": target.github.digest(
                        bodies[target.PRODUCT_PREFIX + name]
                    ),
                }
                for name, path in target.TARGETS.items()
            },
            "empty_layers": 1,
            "independent_tar_implementation": True,
            "independent_runner_or_transport": False,
            "source_to_binary_proved": False,
            "product_qualified": False,
            "publication_authorized": False,
            "four_exported_bodies_equal": True,
        }
        raw = source_json(receipt)
        self.assertEqual(target.bind_external_tar_receipt(
            raw, bodies, comparison, revision=REVISION,
        ), target.github.digest(raw))
        changed = dict(bodies)
        changed[target.PRODUCT_PREFIX + "runtime.deb"] = b"X" * len(
            bodies[target.PRODUCT_PREFIX + "runtime.deb"]
        )
        with self.assertRaisesRegex(ValueError, "three_run_tar_objects"):
            target.bind_external_tar_receipt(
                raw, changed, comparison, revision=REVISION,
            )
        for key, value, reason in (
            ("archive_sha256", "d" * 64, "three_run_tar_identity"),
            ("image_id", "sha256:" + "d" * 64, "three_run_tar_identity"),
            ("independent_runner_or_transport", True,
             "three_run_tar_authority"),
            ("publication_authorized", True, "three_run_tar_authority"),
            ("four_exported_bodies_equal", False, "three_run_tar_authority"),
        ):
            forged = copy.deepcopy(receipt)
            forged[key] = value
            with self.subTest(key=key), self.assertRaisesRegex(
                ValueError, reason,
            ):
                target.bind_external_tar_receipt(
                    source_json(forged), bodies, comparison, revision=REVISION,
                )
        forged = copy.deepcopy(receipt)
        forged["objects"].pop("runtime.deb")
        with self.assertRaisesRegex(ValueError, "three_run_tar_objects"):
            target.bind_external_tar_receipt(
                source_json(forged), bodies, comparison, revision=REVISION,
            )
        forged = copy.deepcopy(receipt)
        forged["objects"]["runtime.deb"]["path"] = "/attacker/runtime.deb"
        with self.assertRaisesRegex(ValueError, "three_run_tar_objects"):
            target.bind_external_tar_receipt(
                source_json(forged), bodies, comparison, revision=REVISION,
            )

    def test_green_package_and_elf_binding_rejects_substitution(self):
        names = target.bodies.PACKAGE_NAMES
        pair = {"green/" + names[0]: b"runtime",
                "green/" + names[1]: b"sdk"}
        r3 = {names[0]: b"runtime", names[1]: b"sdk"}
        product = {
            target.PRODUCT_PREFIX + "libexpat.so.1.13.1": b"narrow",
            target.PRODUCT_PREFIX + "libexpatw.so.1.13.1": b"wide",
        }
        receipt = {"green_libraries_sha256": {
            "narrow": target.github.digest(b"narrow"),
            "wide": target.github.digest(b"wide"),
        }}
        target.bind_pair_bodies(pair, receipt, r3, product)
        changed = dict(r3, **{names[1]: b"substituted"})
        with self.assertRaisesRegex(ValueError,
                                    "three_run_pair_r3_package_bytes"):
            target.bind_pair_bodies(pair, receipt, changed, product)
        changed = dict(product, **{
            target.PRODUCT_PREFIX + "libexpatw.so.1.13.1": b"substituted",
        })
        with self.assertRaisesRegex(ValueError,
                                    "three_run_pair_product_elf_bytes"):
            target.bind_pair_bodies(pair, receipt, r3, changed)

    def test_local_replay_sources_must_match_committed_context(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            files = {}
            names = list(target.REPLAY_FILES)
            names.extend(f"deploy/expat-remediation/mod-{index:02d}.py"
                         for index in range(20))
            for name in names:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                body = f"# {name}\n".encode()
                path.write_bytes(body)
                files[name] = target.github.digest(body)
            context = {"files": files}
            snapshot = root / "private-snapshot"
            receipt = target.pin_local_replay_tcb(
                context, root=root, snapshot=snapshot,
            )
            self.assertEqual(receipt["files"], len(names))
            self.assertEqual(len(receipt["sha256"]), 64)
            self.assertEqual(target.pin_local_replay_tcb(
                context, root=snapshot, closed=True,
            ), receipt)
            hidden_import = snapshot / "deploy/__init__.py"
            hidden_import.write_bytes(b"# unpinned import\n")
            with self.assertRaisesRegex(ValueError,
                                        "three_run_snapshot_extra"):
                target.pin_local_replay_tcb(context, root=snapshot, closed=True)
            hidden_import.unlink()
            cache = snapshot / "deploy/__pycache__"
            cache.mkdir()
            with self.assertRaisesRegex(ValueError,
                                        "three_run_snapshot_extra"):
                target.pin_local_replay_tcb(context, root=snapshot, closed=True)
            cache.rmdir()
            verifier_name = "deploy/expat-141596-counter/verify_debian_pair_141596.py"
            verifier = root / verifier_name
            verifier.write_bytes(b"# altered verifier\n")
            self.assertEqual((snapshot / verifier_name).read_bytes(),
                             f"# {verifier_name}\n".encode())
            self.assertEqual(target.pin_local_replay_tcb(
                context, root=snapshot, closed=True,
            ), receipt)
            with self.assertRaisesRegex(ValueError,
                                        "three_run_local_tcb_mismatch"):
                target.pin_local_replay_tcb(context, root=root)
            verifier.write_bytes(f"# {verifier_name}\n".encode())
            files.pop(target.REPLAY_FILES[1])
            with self.assertRaisesRegex(ValueError,
                                        "three_run_local_tcb_missing_pin"):
                target.pin_local_replay_tcb(context, root=root)


def source_json(value):
    return json.dumps(value, sort_keys=True).encode("utf-8")


if __name__ == "__main__":
    unittest.main()
