"""Build only the Expat laboratory targets from one verified, sealed Git context.

This is diagnostic provenance. It neither proves source-to-binary causality nor
authorizes an image-scan exception or publication.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tarfile
from pathlib import Path

# The workflow invokes this file with -I -S, so only this checked-out sibling is
# made importable. Both files are pinned in the Expat source checksum manifest.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from deploy import build_context as gate  # noqa: E402

TARGETS = ("expat-prepared", "expat-patched-base", "expat-qualification-evidence")
BRANCH_REFS = (
    "refs/heads/agent/expat4-linux-qualification",
    "refs/heads/agent/expat-139881-backport",
    "refs/heads/agent/expat-sealed-context",
    "refs/heads/agent/expat-deb-attestation",
)
DISPATCH_ONLY_REFS = (
    "refs/heads/main",
    "refs/heads/agent/expat-causal-proof-20261209",
)
DOCKERFILE = "deploy/expat-remediation/Dockerfile.lab"


def build_command(target, role, revision):
    """Return a closed Docker command scoped to expected CI metadata."""
    gate.require(sys.platform == "linux", "expat_context_linux_required")
    gate.require(target in TARGETS and role in ("primary", "independent"), "expat_target")
    gate.require(role == "primary" or target == "expat-prepared", "expat_role_target")
    gate.require(re.fullmatch(r"[a-f0-9]{40}", revision) is not None, "expat_revision")
    gate.require(
        os.environ.get("GITHUB_REPOSITORY") == "pamolive/PamOlive-Platform"
        and os.environ.get("GITHUB_SHA") == revision
        and (
            (
                os.environ.get("GITHUB_REF") in DISPATCH_ONLY_REFS
                and os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            )
            or (
                os.environ.get("GITHUB_REF") in BRANCH_REFS
                and os.environ.get("GITHUB_EVENT_NAME") in ("push", "workflow_dispatch")
            )
        )
        and os.environ.get("GITHUB_JOB")
        == ("expat4-linux" if role == "primary" else "expat4-independent"),
        "expat_ci_identity",
    )
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "")
    gate.require(
        re.fullmatch(r"[1-9][0-9]{0,19}", run_id) is not None
        and re.fullmatch(r"[1-9][0-9]{0,2}", attempt) is not None,
        "expat_run_identity",
    )
    argv = [
        "docker",
        "buildx",
        "build",
        "--builder",
        "default",
        "--platform",
        "linux/amd64",
        "--target",
        target,
        "--provenance=false",
        "--sbom=false",
        "--progress=plain",
    ]
    if target == "expat-qualification-evidence":
        runner_temp = Path(os.environ.get("RUNNER_TEMP", ""))
        evidence = Path(os.environ.get("EVIDENCE", ""))
        gate.require(
            runner_temp.is_absolute()
            and ".." not in runner_temp.parts
            and evidence == runner_temp / f"expat4-{run_id}-{attempt}",
            "expat_evidence_scope",
        )
        output = evidence / "native-evidence.tar"
        with gate.directory(output.parent) as parent:
            try:
                os.stat(output.name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise ValueError("expat_evidence_exists")
        argv += ["--output", "type=tar,dest=" + str(output)]
    else:
        prefix = (
            "pamolive-expat4-independent"
            if role == "independent"
            else "pamolive-expat4-prepared"
            if target == "expat-prepared"
            else "pamolive-expat4-lab"
        )
        argv += ["--load", "--tag", f"{prefix}:{revision}-{run_id}-{attempt}"]
        if target == "expat-prepared":
            argv.append("--no-cache")
    return [*argv, "--file", DOCKERFILE, "-"]


def consume(archive_path, receipt_path, manifest_path, probe_path, revision, target, role):
    argv = build_command(target, role, revision)
    receipt, manifest = gate.checked_seal(receipt_path, manifest_path, revision)
    gate.require(DOCKERFILE in manifest["files"], "expat_dockerfile_missing")
    gate.require_probe(probe_path, receipt, manifest)
    archive = receipt["archive"]
    with gate.bound_archive(archive_path, archive["identity"]) as stream:
        gate.verified_tar(stream, receipt, manifest)
        # Docker receives the same verified descriptor; no path reopen or walk.
        result = subprocess.run(argv, stdin=stream, check=False)
        gate.require(type(result.returncode) is int, "expat_docker_returncode")
        gate.require(
            gate.stream_hash(stream, archive["bytes"]) == archive["sha256"],
            "expat_archive_changed",
        )
    return result.returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sealed-archive", type=Path, required=True)
    parser.add_argument("--sealed-receipt", type=Path, required=True)
    parser.add_argument("--source-manifest", type=Path, required=True)
    parser.add_argument("--probe-receipt", type=Path, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--target", choices=TARGETS, required=True)
    parser.add_argument("--role", choices=("primary", "independent"), required=True)
    args = parser.parse_args()
    try:
        return consume(
            args.sealed_archive,
            args.sealed_receipt,
            args.source_manifest,
            args.probe_receipt,
            args.revision,
            args.target,
            args.role,
        )
    except (
        OSError, ValueError, TypeError, KeyError, RecursionError,
        tarfile.TarError, subprocess.SubprocessError,
    ):
        print(
            json.dumps(
                {
                    "consumed": False,
                    "error": "expat_sealed_context_refused",
                    "product_qualified": False,
                    "publication_authorized": False,
                }
            )
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
