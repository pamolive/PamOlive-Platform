"""Synthetic GitHub metadata and ZIPs; no registry, credentials or Docker."""

import hashlib
import io
import json
import stat
import tarfile
import zipfile
from contextlib import redirect_stdout
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from deploy import qualified_artifact as gate
from deploy import qualified_image as image

REV = "a" * 40
RUN = 48358992265
ATTEMPT = 2
REPO_ID = 1449671447


def archive_bytes():
    config = {
        "architecture": "amd64",
        "os": "linux",
        "config": {
            "Env": ["PATH=/usr/bin"],
            "Labels": {
                "org.opencontainers.image.source": image.SOURCE,
                "org.opencontainers.image.revision": REV,
                "io.pamolive.source.license": "AGPL-3.0-or-later",
            },
        },
    }
    raw_config = json.dumps(config).encode()
    config_name = hashlib.sha256(raw_config).hexdigest() + ".json"
    payloads = {
        config_name: raw_config,
        "manifest.json": json.dumps(
            [{"Config": config_name, "RepoTags": [image.TAG], "Layers": []}]
        ).encode(),
    }
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as archive:
        for name, payload in payloads.items():
            item = tarfile.TarInfo(name)
            item.size = len(payload)
            archive.addfile(item, io.BytesIO(payload))
    return output.getvalue(), "sha256:" + hashlib.sha256(raw_config).hexdigest()


def zip_bytes(files, *, symlink=False):
    output = io.BytesIO()
    with zipfile.ZipFile(output, mode="w", compression=zipfile.ZIP_STORED) as archive:
        for name, payload in files:
            item = zipfile.ZipInfo(name)
            item.external_attr = (
                stat.S_IFLNK if symlink and name == image.ARCHIVE else stat.S_IFREG
            ) << 16
            archive.writestr(item, payload)
    return output.getvalue()


class QualifiedArtifactTests(TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.run = {
            "id": RUN,
            "run_attempt": ATTEMPT,
            "path": ".github/workflows/ci.yml",
            "event": "push",
            "head_branch": "main",
            "head_sha": REV,
            "status": "completed",
            "conclusion": "success",
            "head_repository": {"full_name": image.REPOSITORY, "id": REPO_ID},
            "repository": {"full_name": image.REPOSITORY, "id": REPO_ID},
        }
        self.attempt_run = {
            **deepcopy(self.run),
            "run_started_at": "2026-12-09T17:16:30Z",
            "updated_at": "2026-12-09T17:24:07Z",
        }
        archive, config_id = archive_bytes()
        metadata = {
            "schema": image.FORMAT,
            "source": image.SOURCE,
            "revision": REV,
            "platform": "linux/amd64",
            "image_id": config_id,
            "archive_sha256": hashlib.sha256(archive).hexdigest(),
        }
        self.files = [
            (image.ARCHIVE, archive),
            (image.METADATA, json.dumps(metadata).encode()),
        ]
        self.set_zip(zip_bytes(self.files))

    def set_zip(self, raw):
        self.zip_path = self.root / "download.zip"
        self.zip_path.write_bytes(raw)
        self.artifact = {
            "id": 16311507716,
            "name": gate.artifact_name(REV, RUN, ATTEMPT),
            "size_in_bytes": len(raw),
            "digest": "sha256:" + hashlib.sha256(raw).hexdigest(),
            "expired": False,
            "created_at": "2026-12-09T17:23:51Z",
            "workflow_run": {
                "id": RUN,
                "head_sha": REV,
                "head_branch": "main",
                "repository_id": REPO_ID,
                "head_repository_id": REPO_ID,
            },
        }
        self.listing = {"total_count": 1, "artifacts": [self.artifact]}

    def selected(self):
        return gate.select(self.run, self.attempt_run, self.listing, revision=REV, run_id=RUN)

    def test_exact_run_attempt_artifact_digest_and_archive_are_bound(self):
        selected = self.selected()
        self.assertEqual(selected["run_attempt"], ATTEMPT)
        self.assertEqual(selected["artifact_id"], self.artifact["id"])
        result = gate.extract(self.zip_path, selected, self.root / "image")
        self.assertEqual(result["zip_sha256"], self.artifact["digest"][7:])
        self.assertEqual(
            image.verify_bundle(self.root / "image", REV)["image_id"],
            json.loads(self.files[1][1])["image_id"],
        )

    def test_failed_or_wrong_workflow_run_is_refused_before_download(self):
        for changed in (
            {"id": RUN + 1},
            {"run_attempt": ATTEMPT + 1},
            {"run_attempt": True},
            {"status": "in_progress"},
            {"conclusion": "failure"},
            {"path": ".github/workflows/other.yml"},
            {"event": "workflow_dispatch"},
            {"head_branch": "agent/branch"},
            {"head_sha": "b" * 40},
            {"repository": "other/repo"},
            {"repository": {"full_name": "other/repo", "id": REPO_ID}},
            {"head_repository": {"full_name": image.REPOSITORY, "id": REPO_ID + 1}},
        ):
            with self.subTest(changed=changed):
                with self.assertRaises((gate.ArtifactError, image.QualificationError)):
                    gate.select(
                        {**self.run, **changed},
                        self.attempt_run,
                        self.listing,
                        revision=REV,
                        run_id=RUN,
                    )

    def test_ambiguous_stale_or_cross_run_artifact_is_refused(self):
        for changed in (
            {"name": f"pamolive-linux-amd64-{REV}"},
            {"name": gate.artifact_name(REV, RUN, ATTEMPT - 1)},
            {"expired": True},
            {"digest": "sha256:not-a-hash"},
            {"size_in_bytes": 0},
            {"created_at": "2026-12-09T17:16:30Z"},
            {"created_at": "2026-12-09T17:24:08Z"},
            {"workflow_run": {**self.artifact["workflow_run"], "id": RUN + 1}},
            {"workflow_run": {**self.artifact["workflow_run"], "head_sha": "b" * 40}},
            {"workflow_run": {**self.artifact["workflow_run"], "repository_id": REPO_ID + 1}},
        ):
            with self.subTest(changed=changed), self.assertRaises(gate.ArtifactError):
                gate.select(
                    self.run,
                    self.attempt_run,
                    {"total_count": 1, "artifacts": [{**self.artifact, **changed}]},
                    revision=REV,
                    run_id=RUN,
                )
        with self.assertRaises(gate.ArtifactError):
            gate.select(
                self.run,
                self.attempt_run,
                {"total_count": 2, "artifacts": [self.artifact, self.artifact]},
                revision=REV,
                run_id=RUN,
            )
        with self.assertRaises(gate.ArtifactError):
            gate.select(
                self.run,
                self.attempt_run,
                {"total_count": 101, "artifacts": []},
                revision=REV,
                run_id=RUN,
            )

    def test_prior_attempt_cannot_pre_name_future_attempt_artifact(self):
        prior = {
            **self.artifact,
            # The name claims attempt 2, but the bytes existed before it started.
            "created_at": "2026-12-09T17:10:00Z",
        }
        with self.assertRaisesRegex(gate.ArtifactError, "artifact_attempt_window"):
            gate.select(
                self.run,
                self.attempt_run,
                {"total_count": 1, "artifacts": [prior]},
                revision=REV,
                run_id=RUN,
            )

    def test_attempt_metadata_must_match_completed_successful_main_run(self):
        for changed in (
            {"id": RUN + 1},
            {"run_attempt": ATTEMPT - 1},
            {"path": ".github/workflows/other.yml"},
            {"event": "workflow_dispatch"},
            {"status": "in_progress"},
            {"conclusion": "failure"},
            {"head_sha": "b" * 40},
            {"run_started_at": None},
            {"updated_at": "2026-12-09T17:16:30Z"},
            {"repository": {"full_name": image.REPOSITORY, "id": REPO_ID + 1}},
        ):
            with self.subTest(changed=changed):
                with self.assertRaises((gate.ArtifactError, image.QualificationError)):
                    gate.select(
                        self.run,
                        {**self.attempt_run, **changed},
                        self.listing,
                        revision=REV,
                        run_id=RUN,
                    )

    def test_before_push_recheck_refuses_newer_rerun(self):
        selection_path = self.root / "selection.json"
        selection_path.write_text(json.dumps(self.selected()))
        fresh_run = {**self.run, "run_attempt": ATTEMPT + 1, "status": "in_progress"}
        with self.assertRaises((gate.ArtifactError, image.QualificationError)):
            gate.read_selection(
                selection_path,
                fresh_run,
                self.attempt_run,
                self.listing,
                revision=REV,
                run_id=RUN,
            )

    def test_zip_bytes_are_verified_before_extraction(self):
        selected = self.selected()
        with self.zip_path.open("ab") as output:
            output.write(b"tamper")
        with self.assertRaises(gate.ArtifactError):
            gate.extract(self.zip_path, selected, self.root / "image")
        self.assertFalse((self.root / "image").exists())

    def test_zip_structure_is_closed_even_when_metadata_matches(self):
        for files, symlink in (
            (self.files + [("extra", b"public")], False),
            (self.files + [(image.ARCHIVE, self.files[0][1])], False),
            ([("nested/" + name, body) for name, body in self.files], False),
            (self.files, True),
        ):
            with self.subTest(files=[name for name, _ in files], symlink=symlink):
                self.set_zip(zip_bytes(files, symlink=symlink))
                with self.assertRaises(gate.ArtifactError):
                    gate.extract(self.zip_path, self.selected(), self.root / "image")
                self.assertFalse((self.root / "image").exists())

    def test_selection_rechecked_against_run_and_artifact_list(self):
        selection_path = self.root / "selection.json"
        selection = self.selected()
        selection_path.write_text(json.dumps(selection))
        self.assertEqual(
            gate.read_selection(
                selection_path,
                self.run,
                self.attempt_run,
                self.listing,
                revision=REV,
                run_id=RUN,
            ),
            selection,
        )
        for mutation in ({"artifact_id": 1}, {"run_attempt": 1}, {"artifact_digest": "x"}):
            selection_path.write_text(json.dumps({**selection, **mutation}))
            with self.subTest(mutation=mutation), self.assertRaises(gate.ArtifactError):
                gate.read_selection(
                    selection_path,
                    self.run,
                    self.attempt_run,
                    self.listing,
                    revision=REV,
                    run_id=RUN,
                )
        selection_path.write_text('{"artifact_id":1,"artifact_id":2}')
        with self.assertRaises(gate.ArtifactError):
            gate.read_selection(
                selection_path,
                self.run,
                self.attempt_run,
                self.listing,
                revision=REV,
                run_id=RUN,
            )

    def test_artifact_listing_and_run_are_not_mutated(self):
        run, attempt_run, listing = (
            deepcopy(self.run),
            deepcopy(self.attempt_run),
            deepcopy(self.listing),
        )
        self.selected()
        self.assertEqual(self.run, run)
        self.assertEqual(self.attempt_run, attempt_run)
        self.assertEqual(self.listing, listing)

    def test_two_phase_cli_verifies_exact_zip_before_bundle_verifier(self):
        run_path = self.root / "run.json"
        attempt_path = self.root / "attempt.json"
        listing_path = self.root / "artifacts.json"
        selection_path = self.root / "selection.json"
        run_path.write_text(json.dumps(self.run))
        attempt_path.write_text(json.dumps(self.attempt_run))
        listing_path.write_text(json.dumps(self.listing))
        common = [
            "--run",
            str(run_path),
            "--attempt-run",
            str(attempt_path),
            "--artifacts",
            str(listing_path),
            "--revision",
            REV,
            "--run-id",
            str(RUN),
            "--selection",
            str(selection_path),
        ]
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(gate.main(["select", *common]), 0)
        self.assertEqual(output.getvalue().strip(), str(self.artifact["id"]))
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(
                gate.main(
                    [
                        "extract",
                        *common,
                        "--zip",
                        str(self.zip_path),
                        "--destination",
                        str(self.root / "image"),
                    ]
                ),
                0,
            )
        self.assertEqual(json.loads(output.getvalue())["artifact_id"], self.artifact["id"])
        self.assertEqual(image.verify_bundle(self.root / "image", REV)["revision"], REV)
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(gate.main(["verify", *common]), 0)
        self.assertEqual(output.getvalue().strip(), str(self.artifact["id"]))
