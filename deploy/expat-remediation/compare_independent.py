"""Passive, fail-closed comparison of two independent Expat CI artifacts.

This compares package bytes under a recorded common toolchain. It does not
qualify a product image or turn a builder's historical V3 receipt into proof.
The caller downloads artifacts by the exact GitHub IDs supplied by job outputs.
"""

import io
import json
import re
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from verify_package_export import (  # noqa: E402 -- isolated script bootstrap
    MAX_OUTER,
    PINS,
    digest,
    members,
    read_regular,
    require,
    verify_evidence,
    verify_package_tar,
)

BASE_IMAGE_DIGEST = "5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b"
BASE_LINE = (
    "FROM python:3.12.16-slim-trixie@sha256:" + BASE_IMAGE_DIGEST + " AS expat-prepared"
).encode("ascii")

FIRST_FILES = frozenset({
    "run.json", "source-checks.txt", "inputs.sha256", "committed-context.json",
    "context-source-checks.txt", "prepared.log", "authentication.log",
    "authentication-status.json", "authentication-cleanup.json",
    "authentication-journals.tar", "toolchain.txt", "full-packages.txt",
    "binaries.sha256",
    "native-build.log", "proof-export.log", "native-evidence.tar",
    "package-export.json", "outcomes.json",
})
SECOND_FILES = frozenset({
    "run.json", "inputs.sha256", "committed-context.json", "toolchain.txt",
    "full-packages.txt", "binaries.sha256", "packages.tar", "build-status.json",
})
LIMITS = {
    "native-evidence.tar": MAX_OUTER,
    "packages.tar": 1024**2,
    "authentication-journals.tar": 8 * 1024**2,
    "prepared.log": 8 * 1024**2,
    "native-build.log": 8 * 1024**2,
    "authentication.log": 2 * 1024**2,
    "proof-export.log": 2 * 1024**2,
}
MAX_FIRST_ZIP = 64 * 1024**2
MAX_SECOND_ZIP = 4 * 1024**2
MAX_SMALL = 256 * 1024
MAX_TOTAL_UNCOMPRESSED = 32 * 1024**2
TOOLCHAIN_PIN = (
    "autoconf\t2.72-3.1\n"
    "automake\t1:1.17-4\n"
    "binutils\t2.44-3\n"
    "debhelper\t13.24.2\n"
    "docbook-to-man\t1:2.0.0-48\n"
    "docbook2x\t0.8.8-18\n"
    "dpkg-dev\t1.22.22\n"
    "gcc\t4:14.2.0-1\n"
    "gpg\t2.4.7-21+deb13u1+b5\n"
    "libexpat1:amd64\t2.9.0-1~deb13u1\n"
    "libexpat1-dev:amd64\t2.9.0-1~deb13u1\n"
    "libtool\t2.5.4-4\n"
    "pkg-config:amd64\t1.8.1-4\n"
).encode("ascii")
require(digest(TOOLCHAIN_PIN) ==
        "4f607f4c6f525cfaced66cf2cfa0ee774376218607c62e2f29d2d07fa35e4f59",
        "reviewed_toolchain_version_pin")
BINARY_PATHS = (
    "/usr/bin/dpkg-buildpackage", "/usr/bin/dpkg-source", "/usr/bin/dpkg-deb",
    "/usr/bin/dpkg-checkbuilddeps", "/usr/bin/gcc", "/usr/bin/g++",
    "/usr/bin/make", "/usr/bin/ar", "/usr/bin/tar", "/usr/bin/gzip",
    "/usr/bin/patch", "/usr/local/bin/python", "/usr/bin/gpg",
    "/usr/bin/ld", "/usr/bin/as", "/usr/lib/gcc/x86_64-linux-gnu/14/cc1",
)


def binary_inventory(raw):
    require(type(raw) is bytes and 0 < len(raw) < 4096, "binary_inventory_budget")
    lines = raw.decode("ascii").splitlines(keepends=True)
    require(len(lines) == len(BINARY_PATHS), "binary_inventory_count")
    for line, path in zip(lines, BINARY_PATHS, strict=True):
        require(re.fullmatch(r"[a-f0-9]{64}  " + re.escape(path) + r"\n", line)
                is not None, "binary_inventory_identity")


def package_inventory(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_SMALL,
            "package_inventory_budget")
    lines = raw.decode("ascii").splitlines(keepends=True)
    require(0 < len(lines) <= 5000 and all(
        re.fullmatch(r"[a-z0-9][a-z0-9+.-]*(?::[a-z0-9]+)?\t[\x21-\x7e]+\n", line)
        for line in lines
    ), "package_inventory_schema")


def recipe_binding(context_raw, source_list_raw, revision):
    context = json.loads(context_raw)
    require(type(context) is dict and set(context) == {
        "schema", "revision", "archive_sha256", "files", "recipe_bound"
    } and context["schema"] == "pamolive.committed-build-context.v1"
            and context["revision"] == revision and context["recipe_bound"] is False
            and type(context["files"]) is dict, "context_schema_identity")
    hashes = {}
    for line in source_list_raw.decode("ascii").splitlines():
        match = re.fullmatch(r"([a-f0-9]{64})  ([a-zA-Z0-9_./-]+)", line)
        require(match is not None and match[2] not in hashes, "source_manifest_schema")
        hashes[match[2]] = match[1]
    for name in ("Dockerfile.lab", "materials.json", "build_debian.py"):
        path = "deploy/expat-remediation/" + name
        raw = read_regular(Path(__file__).parent / name, MAX_SMALL)
        require(hashes.get(path) == digest(raw)
                and context["files"].get(path) == digest(raw),
                "recipe_material_context_binding")
        if name == "Dockerfile.lab":
            require(raw.splitlines()[1] == BASE_LINE, "base_image_digest")
            recipe_sha = digest(raw)
        elif name == "materials.json":
            materials_sha = digest(raw)
    return recipe_sha, materials_sha


def archive_files(raw, expected):
    require(type(raw) is bytes and raw.startswith(b"PK\x03\x04"), "zip_header")
    result = {}
    total = 0
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        require(not archive.comment, "zip_comment")
        require(len(archive.infolist()) == len(expected), "zip_member_count")
        folded = set()
        for item in archive.infolist():
            name = item.filename
            require(name in expected and name not in result and not item.is_dir()
                    and name.casefold() not in folded
                    and item.flag_bits & ~(0x8 | 0x800) == 0
                    and item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                    and item.file_size >= 0,
                    "zip_member_closure")
            folded.add(name.casefold())
            mode = item.external_attr >> 16
            require((mode & 0o170000) == 0o100000 and not mode & 0o7000,
                    "zip_regular_file_mode")
            cap = LIMITS.get(name, MAX_SMALL)
            require(item.file_size <= cap, "zip_member_budget")
            total += item.file_size
            require(total <= MAX_TOTAL_UNCOMPRESSED, "zip_total_budget")
            with archive.open(item) as stream:
                body = stream.read(cap + 1)
            require(len(body) == item.file_size, "zip_member_short")
            result[name] = body
    require(set(result) == expected, "zip_missing_member")
    return result


def artifact_identity(meta, raw, *, artifact_id, artifact_digest, name, sha, run_id):
    require(type(meta) is dict and type(artifact_id) is int and artifact_id > 0,
            "artifact_identity")
    require(re.fullmatch(r"sha256:[a-f0-9]{64}", artifact_digest or "") is not None,
            "artifact_digest_format")
    actual = "sha256:" + digest(raw)
    require(actual == artifact_digest and meta.get("digest") == artifact_digest,
            "artifact_zip_sha256")
    workflow = meta.get("workflow_run")
    require(meta.get("id") == artifact_id and meta.get("name") == name
            and meta.get("expired") is False and meta.get("size_in_bytes") == len(raw)
            and type(workflow) is dict and workflow.get("id") == run_id
            and workflow.get("head_sha") == sha, "artifact_run_identity")


def run_identity(body, *, sha, run_id, attempt, job, repository):
    row = json.loads(body)
    require(type(row) is dict and set(row) == {
        "GITHUB_SHA", "GITHUB_REF", "GITHUB_REPOSITORY", "GITHUB_EVENT_NAME",
        "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_JOB", "RUNNER_OS",
        "RUNNER_ARCH", "ImageOS", "ImageVersion", "TREE_SHA",
        "product_qualified", "publication_authorized",
    } and row.get("GITHUB_SHA") == sha
            and row.get("GITHUB_RUN_ID") == str(run_id)
            and row.get("GITHUB_RUN_ATTEMPT") == str(attempt)
            and row.get("GITHUB_JOB") == job
            and row.get("GITHUB_REF") == "refs/heads/agent/expat4-linux-qualification"
            and row.get("GITHUB_REPOSITORY") == repository
            and row.get("product_qualified") is False
            and row.get("publication_authorized") is False,
            "artifact_run_receipt")
    require(repository == "pamolive/PamOlive-Platform", "repository_identity")


def package_bodies(raw):
    rows = members(raw, 1024**2, outer=False)
    return {item.name: body for item, body in rows}


def compare(first, second, first_meta, second_meta, *, first_id, first_digest,
            second_id, second_digest, sha, run_id, attempt, repository,
            expected_context, expected_inputs, expected_toolchain):
    require(re.fullmatch(r"[a-f0-9]{40}", sha or "") is not None
            and type(run_id) is int and run_id > 0 and type(attempt) is int
            and attempt > 0, "ci_identity")
    artifact_identity(
        first_meta, first, artifact_id=first_id, artifact_digest=first_digest,
        name=f"expat4-r3-linux-{sha}-{run_id}-{attempt}", sha=sha, run_id=run_id,
    )
    artifact_identity(
        second_meta, second, artifact_id=second_id, artifact_digest=second_digest,
        name=f"expat4-independent-{sha}-{run_id}-{attempt}", sha=sha, run_id=run_id,
    )
    require(first_id != second_id, "same_artifact_id")
    a = archive_files(first, FIRST_FILES)
    b = archive_files(second, SECOND_FILES)
    run_identity(a["run.json"], sha=sha, run_id=run_id, attempt=attempt,
                 job="expat4-linux", repository=repository)
    run_identity(b["run.json"], sha=sha, run_id=run_id, attempt=attempt,
                 job="expat4-independent", repository=repository)
    require(a["committed-context.json"] == expected_context
            and b["committed-context.json"] == expected_context,
            "committed_context_mismatch")
    require(a["inputs.sha256"] == expected_inputs
            and b["inputs.sha256"] == expected_inputs,
            "authenticated_input_manifest_mismatch")
    recipe_sha, materials_sha = recipe_binding(expected_context, expected_inputs, sha)
    require(a["toolchain.txt"] == expected_toolchain
            and b["toolchain.txt"] == expected_toolchain
            and a["full-packages.txt"] == b["full-packages.txt"]
            and a["binaries.sha256"] == b["binaries.sha256"]
            and a["binaries.sha256"], "toolchain_mismatch")
    binary_inventory(a["binaries.sha256"])
    package_inventory(a["full-packages.txt"])
    require(json.loads(b["build-status.json"]) == {
        "build_succeeded": True, "product_qualified": False,
    }, "second_build_status")
    observed = verify_evidence(a["native-evidence.tar"])
    first_package_tar = next(body for item, body in members(
        a["native-evidence.tar"], MAX_OUTER, outer=True
    ) if item.name == "build/packages.tar")
    second_observed = verify_package_tar(b["packages.tar"])
    left = package_bodies(first_package_tar)
    right = package_bodies(b["packages.tar"])
    require(set(left) == set(right) == set(PINS), "package_pair_closure")
    require(all(left[name] == right[name] for name in PINS), "package_byte_difference")
    return {
        "schema": "pamolive.expat-independent-byte-compare/1",
        "revision": sha, "run_id": run_id, "run_attempt": attempt,
        "jobs": ["expat4-linux", "expat4-independent"],
        "artifact_ids": [first_id, second_id],
        "artifact_zip_sha256": [digest(first), digest(second)],
        "context_sha256": digest(expected_context),
        "inputs_sha256": digest(expected_inputs),
        "recipe_sha256": recipe_sha,
        "base_image_digest": "sha256:" + BASE_IMAGE_DIGEST,
        "materials_manifest_sha256": materials_sha,
        "toolchain_versions_sha256": digest(expected_toolchain),
        "full_packages_sha256": digest(a["full-packages.txt"]),
        "toolchain_binaries_sha256": digest(a["binaries.sha256"]),
        "package_archive_sha256": [observed["archive_sha256"],
                                   second_observed["archive_sha256"]],
        "packages": observed["packages"],
        "byte_equal": True,
        "reproducible_under_recorded_tcb": False,
        "source_to_binary_proved": False,
        "product_qualified": False,
        "fixed4_admitted": False,
        "authorizes_exception": False,
        "publication_authorized": False,
    }


if __name__ == "__main__":
    require(len(sys.argv) == 16, "usage_compare_15_arguments")
    (first_zip, second_zip, first_meta, second_meta, first_id, first_digest,
     second_id, second_digest, sha, run_id, attempt, repository,
     context, inputs, output) = sys.argv[1:]
    result = compare(
        read_regular(first_zip, MAX_FIRST_ZIP),
        read_regular(second_zip, MAX_SECOND_ZIP),
        json.loads(read_regular(first_meta, MAX_SMALL)),
        json.loads(read_regular(second_meta, MAX_SMALL)),
        first_id=int(first_id), first_digest=first_digest,
        second_id=int(second_id), second_digest=second_digest,
        sha=sha, run_id=int(run_id), attempt=int(attempt), repository=repository,
        expected_context=read_regular(context, MAX_SMALL),
        expected_inputs=read_regular(inputs, MAX_SMALL),
        expected_toolchain=TOOLCHAIN_PIN,
    )
    with Path(output).open("x", encoding="utf-8") as stream:
        json.dump(result, stream, sort_keys=True, indent=2)
        stream.write("\n")
