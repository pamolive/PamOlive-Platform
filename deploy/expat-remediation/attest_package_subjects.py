"""Prepare two Expat byte-observation subjects for a diagnostic attestation.

This controller replays the independent comparison from exact GitHub artifacts.
It neither proves source-to-binary causality nor qualifies a product image.
The signature is created by the separate, main-only GitHub Actions job.
"""

import json
import os
import re
import stat
import sys
from pathlib import Path

# -I deliberately omits the script directory; admit only this tracked sibling tree.
sys.path.insert(0, str(Path(__file__).resolve().parent))

import compare_independent as cmp
from verify_package_export import PINS, digest, members, read_regular, require

REPOSITORY = "pamolive/PamOlive-Platform"
WORKFLOW = ".github/workflows/expat4-linux-qualification.yml"
PREDICATE_TYPE = (
    "https://github.com/pamolive/PamOlive-Platform/attestations/"
    "expat-package-byte-observation/v1"
)
MAX_COMPARE_ZIP = 1024**2
MAX_VERIFIED_JSON = 1024**2


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def normalize_digest(value):
    if type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value):
        value = "sha256:" + value
    require(type(value) is str and re.fullmatch(r"sha256:[a-f0-9]{64}", value),
            "artifact_digest_format")
    return value


def artifacts(first_zip, second_zip, first_meta, second_meta, compare_zip,
              compare_meta, *, first_id, first_digest, second_id, second_digest,
              compare_id, compare_digest, sha, run_id, attempt, repository,
              ref, event, context, inputs):
    require(repository == REPOSITORY and ref == "refs/heads/main"
            and event == "workflow_dispatch" and re.fullmatch(r"[a-f0-9]{40}", sha or "")
            and type(run_id) is int and run_id > 0
            and type(attempt) is int and attempt > 0, "attestation_run_scope")
    require(len({first_id, second_id, compare_id}) == 3, "artifact_id_collision")
    first_digest = normalize_digest(first_digest)
    second_digest = normalize_digest(second_digest)
    compare_digest = normalize_digest(compare_digest)
    result = cmp.compare(
        first_zip, second_zip, first_meta, second_meta,
        first_id=first_id, first_digest=first_digest,
        second_id=second_id, second_digest=second_digest,
        sha=sha, run_id=run_id, attempt=attempt, repository=repository,
        expected_ref=ref, expected_event=event,
        expected_context=context, expected_inputs=inputs,
        expected_toolchain=cmp.TOOLCHAIN_PIN,
    )
    cmp.artifact_identity(
        compare_meta, compare_zip, artifact_id=compare_id,
        artifact_digest=compare_digest,
        name=f"expat4-byte-compare-{sha}-{run_id}-{attempt}",
        sha=sha, run_id=run_id,
    )
    for metadata in (first_meta, second_meta, compare_meta):
        require(metadata.get("workflow_run", {}).get("head_branch") == "main",
                "artifact_branch_identity")
    compare_raw = cmp.archive_files(compare_zip, {"compare.json"})["compare.json"]
    comparison = cmp.strict_json(compare_raw)
    require(comparison == result and result["byte_equal"] is True
            and result["source_to_binary_proved"] is False
            and result["product_qualified"] is False
            and result["publication_authorized"] is False,
            "comparison_receipt_mismatch")
    first = cmp.archive_files(first_zip, cmp.FIRST_FILES)
    package_tar = next(
        body for item, body in members(first["native-evidence.tar"], cmp.MAX_OUTER, outer=True)
        if item.name == "build/packages.tar"
    )
    bodies = cmp.package_bodies(package_tar)
    require(set(bodies) == set(PINS), "attested_package_closure")
    require(all((len(bodies[name]), digest(bodies[name])) == PINS[name] for name in PINS),
            "attested_package_bytes")
    subjects = [{"name": name, "bytes": len(bodies[name]), "sha256": digest(bodies[name])}
                for name in PINS]
    require(subjects == [
        {"name": row["name"], "bytes": row["bytes"], "sha256": row["sha256"]}
        for row in result["packages"]
    ], "attested_package_comparison")
    predicate = {
        "schema": "pamolive.expat-package-byte-observation/1",
        "scope": "two byte-equal observed packages under recorded CI",
        "repository": repository, "workflow": WORKFLOW,
        "ref": ref, "event": event, "revision": sha,
        "run_id": run_id, "run_attempt": attempt,
        "artifacts": [
            {"job": "expat4-linux", "id": first_id, "zip_sha256": first_digest},
            {"job": "expat4-independent", "id": second_id, "zip_sha256": second_digest},
            {"job": "expat4-compare", "id": compare_id, "zip_sha256": compare_digest},
        ],
        "compare_json_sha256": digest(compare_raw),
        "subjects": subjects,
        "byte_equal": True,
        "reproducible_under_recorded_tcb": False,
        "source_to_binary_proved": False,
        "product_qualified": False,
        "fixed4_admitted": False,
        "authorizes_exception": False,
        "publication_authorized": False,
    }
    return bodies, predicate


def write_subjects(directory, bodies, predicate):
    directory = Path(directory)
    require(not directory.exists() and not directory.is_symlink(), "subjects_output_exists")
    directory.mkdir(mode=0o700)
    state = directory.lstat()
    require(stat.S_ISDIR(state.st_mode) and stat.S_IMODE(state.st_mode) == 0o700
            and state.st_uid == os.geteuid(), "subjects_output_private")
    handle = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for name in PINS:
            require(name in bodies and "/" not in name and "\\" not in name,
                    "subject_name")
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=handle)
            with os.fdopen(fd, "wb", buffering=0) as stream:
                require(stream.write(bodies[name]) == len(bodies[name]), "subject_short_write")
                stream.flush()
                os.fsync(stream.fileno())
                os.fchmod(stream.fileno(), 0o400)
        raw = canonical(predicate)
        fd = os.open("predicate.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=handle)
        with os.fdopen(fd, "wb", buffering=0) as stream:
            require(stream.write(raw) == len(raw), "predicate_short_write")
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(handle)


def cli():
    require(len(sys.argv) == 20, "usage_attest_19_arguments")
    (first_zip, second_zip, first_meta, second_meta, compare_zip, compare_meta,
     first_id, first_digest, second_id, second_digest, compare_id, compare_digest,
     sha, run_id, attempt, repository, context, inputs, output) = sys.argv[1:]
    bodies, predicate = artifacts(
        read_regular(first_zip, cmp.MAX_FIRST_ZIP),
        read_regular(second_zip, cmp.MAX_SECOND_ZIP),
        cmp.cli_metadata(first_meta), cmp.cli_metadata(second_meta),
        read_regular(compare_zip, MAX_COMPARE_ZIP), cmp.cli_metadata(compare_meta),
        first_id=int(first_id), first_digest=first_digest,
        second_id=int(second_id), second_digest=second_digest,
        compare_id=int(compare_id), compare_digest=compare_digest,
        sha=sha, run_id=int(run_id), attempt=int(attempt), repository=repository,
        ref=os.environ["GITHUB_REF"], event=os.environ["GITHUB_EVENT_NAME"],
        context=read_regular(context, cmp.MAX_SMALL),
        inputs=read_regular(inputs, cmp.MAX_SMALL),
    )
    write_subjects(output, bodies, predicate)
    print(json.dumps({"subjects_prepared": len(bodies), "diagnostic_only": True}))


if __name__ == "__main__":
    cli()
