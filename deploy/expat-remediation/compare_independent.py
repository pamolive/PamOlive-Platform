"""Passive, fail-closed comparison of two independent Expat CI artifacts.

This compares package bytes under a recorded common toolchain. It does not
qualify a product image or turn a builder's historical V3 receipt into proof.
The caller downloads artifacts by the exact GitHub IDs supplied by job outputs.
"""

import io
import json
import re
import sys
import tarfile
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from causal_probe import (  # noqa: E402 -- isolated script bootstrap
    ELF_EXPORTS,
    LIBRARIES,
    MARKED_EXPORT,
    PACKAGE,
    SOURCES,
    marked_elf_symbols,
    marker,
    package_payload_bytes,
)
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
    "authentication-journals.tar", "authentication-snapshot.json",
    "toolchain.txt", "full-packages.txt",
    "binaries.sha256",
    "native-build.log", "proof-export.log", "native-evidence.tar",
    "package-export.json", "outcomes.json",
})
SECOND_FILES = frozenset({
    "run.json", "inputs.sha256", "committed-context.json", "toolchain.txt",
    "full-packages.txt", "binaries.sha256", "packages.tar", "independent.log",
    "build-status.json", "cleanup.json", "snapshot.json", "causal-probe.json",
    "causal-libexpat.so", "causal-libexpatw.so", MARKED_EXPORT,
})
LIMITS = {
    "native-evidence.tar": MAX_OUTER,
    "packages.tar": 1024**2,
    "authentication-journals.tar": 8 * 1024**2,
    "prepared.log": 8 * 1024**2,
    "native-build.log": 8 * 1024**2,
    "authentication.log": 2 * 1024**2,
    "proof-export.log": 2 * 1024**2,
    "independent.log": 8 * 1024**2,
    "causal-libexpat.so": 2 * 1024**2,
    "causal-libexpatw.so": 2 * 1024**2,
    MARKED_EXPORT: 1024**2,
}
MAX_FIRST_ZIP = 64 * 1024**2
MAX_SECOND_ZIP = 12 * 1024**2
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
    "/usr/bin/ld", "/usr/bin/as", "/usr/libexec/gcc/x86_64-linux-gnu/14/cc1",
)
AUTH_JOURNAL_NAMES = frozenset({
    "AUTHENTICATED.json", "debian-cleartext", "pure.json", "python-config.json",
} | {
    f"{purpose}-{action}/{name}"
    for purpose in ("debian", "expat", "python")
    for action in ("import", "keys", "verify")
    for name in ("intent.json", "pid.json", "stdout", "stderr", "result.json")
})


def strict_json(raw):
    """Reject parser ambiguities at every depth, including GitHub API DATA."""
    require(type(raw) is bytes and 0 < len(raw) <= MAX_SMALL, "json_budget")

    def object_pairs(pairs):
        value = {}
        for key, item in pairs:
            require(key not in value, "json_duplicate_key")
            value[key] = item
        return value

    def forbidden_number(value):
        raise ValueError("json_noninteger_or_nonfinite_number")

    return json.loads(
        raw.decode("utf-8"), object_pairs_hook=object_pairs,
        parse_constant=forbidden_number, parse_float=forbidden_number,
    )


def cli_metadata(path):
    return strict_json(read_regular(path, MAX_SMALL))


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


def snapshot_receipt(files, receipt_name, mode, names):
    row = strict_json(files[receipt_name])
    require(type(row) is dict and set(row) == {
        "schema", "mode", "state", "frontend_exit", "files", "product_qualified"
    } and row["schema"] == "pamolive.expat-container-snapshot/1"
            and row["mode"] == mode
            and row["state"] == "FROZEN_AFTER_ACKNOWLEDGED_REMOVAL"
            and type(row["frontend_exit"]) is int and row["frontend_exit"] == 0
            and row["product_qualified"] is False and type(row["files"]) is dict
            and set(row["files"]) == names, "snapshot_receipt_schema")
    require(row["files"] == {
        name: {"bytes": len(files[name]), "sha256": digest(files[name])}
        for name in names
    }, "snapshot_receipt_bytes")


def authentication_journals(raw):
    rows = members(raw, 8 * 1024**2, outer=False)
    require(rows and all(item.name in AUTH_JOURNAL_NAMES and item.isfile()
                         for item, _ in rows), "auth_journal_allowlist")
    bodies = {item.name: body for item, body in rows}
    require(set(bodies) == AUTH_JOURNAL_NAMES, "auth_journal_required_evidence")
    pure = strict_json(bodies["pure.json"])
    require(type(pure) is dict and type(pure.get("tests")) is int
            and pure["tests"] > 0 and pure.get("failures") == 0
            and pure.get("errors") == 0 and pure.get("skips") == 0
            and pure.get("external_attempts") == []
            and pure.get("downloaded_payload_PGP_XML_parser_or_compiler_executed") is False,
            "auth_pure_receipt")
    config = strict_json(bodies["python-config.json"])
    require(type(config) is dict and type(config.get("version")) is str
            and type(config.get("sysconfig")) is dict,
            "auth_python_config")
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for item, body in sorted(rows, key=lambda row: row[0].name):
            canonical = tarfile.TarInfo(item.name)
            canonical.size = len(body)
            canonical.mode = 0o600
            canonical.uid = canonical.gid = canonical.mtime = 0
            archive.addfile(canonical, io.BytesIO(body))
    require(raw == output.getvalue(), "auth_journal_noncanonical")


def recipe_binding(context_raw, source_list_raw, revision):
    context = strict_json(context_raw)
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


def run_identity(body, *, sha, run_id, attempt, job, repository, expected_ref,
                 expected_event):
    row = strict_json(body)
    require(type(row) is dict and set(row) == {
        "GITHUB_SHA", "GITHUB_REF", "GITHUB_REPOSITORY", "GITHUB_EVENT_NAME",
        "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_JOB", "RUNNER_OS",
        "RUNNER_ARCH", "ImageOS", "ImageVersion", "TREE_SHA",
        "product_qualified", "publication_authorized",
    } and row.get("GITHUB_SHA") == sha
            and row.get("GITHUB_RUN_ID") == str(run_id)
            and row.get("GITHUB_RUN_ATTEMPT") == str(attempt)
            and row.get("GITHUB_JOB") == job
            and row.get("GITHUB_REF") == expected_ref
            and row.get("GITHUB_EVENT_NAME") == expected_event
            and row.get("GITHUB_REPOSITORY") == repository
            and row.get("product_qualified") is False
            and row.get("publication_authorized") is False,
            "artifact_run_receipt")
    require(repository == "pamolive/PamOlive-Platform", "repository_identity")
    require(
        (expected_ref in {
            "refs/heads/agent/expat4-linux-qualification",
            "refs/heads/agent/expat-139881-backport",
            "refs/heads/agent/expat-sealed-context",
            "refs/heads/agent/expat-deb-attestation",
        }
         and expected_event in {"push", "workflow_dispatch"})
        or (expected_ref == "refs/heads/main"
            and expected_event == "workflow_dispatch")
        or (expected_ref == "refs/heads/agent/expat-causal-proof-20261209"
            and expected_event == "workflow_dispatch"),
        "controller_event_ref",
    )


def package_bodies(raw):
    rows = members(raw, 1024**2, outer=False)
    return {item.name: body for item, body in rows}


def causal_receipt(raw, *, sha, run_id, attempt, packages_tar, observed, files):
    """Bind a disposable build observation without promoting its authority."""
    row = strict_json(raw)
    require(type(row) is dict and set(row) == {
        "schema", "revision", "run_id", "run_attempt", "source_post_sha256",
        "marker_sha256", "clean_package_sha256", "marked_package_sha256",
        "clean_elf_sha256", "marked_elf_sha256", "clean_export_sha256",
        "source_files_compiled_observed", "source_to_binary_proved",
        "product_qualified", "authorizes_exception", "publication_authorized",
    } and row["schema"] == "pamolive.expat-causal-differential/1"
            and row["revision"] == sha and row["run_id"] == run_id
            and row["run_attempt"] == attempt
            and row["source_files_compiled_observed"] is True
            and all(row[name] is False for name in (
                "source_to_binary_proved", "product_qualified",
                "authorizes_exception", "publication_authorized")),
            "causal_receipt_identity_or_authority")
    require(row["source_post_sha256"] == {
        name: expected for name, (_, expected) in SOURCES.items()
    } and row["marker_sha256"] == {
        name: digest(marker(name, sha, str(run_id), str(attempt)))
        for name in SOURCES
    }, "causal_receipt_source_or_marker")
    clean_package = next(item for item in observed["packages"]
                         if item["name"].startswith("libexpat1_"))
    require(row["clean_package_sha256"] == clean_package["sha256"]
            and row["clean_export_sha256"] == digest(packages_tar)
            and row["marked_package_sha256"] == digest(files[MARKED_EXPORT])
            and row["marked_package_sha256"] != row["clean_package_sha256"],
            "causal_receipt_package_binding")
    for field in ("clean_elf_sha256", "marked_elf_sha256"):
        value = row[field]
        require(type(value) is dict and set(value) == set(LIBRARIES)
                and all(type(item) is str and re.fullmatch(r"[a-f0-9]{64}", item)
                        for item in value.values()), "causal_receipt_elf_schema")
    require(all(row["clean_elf_sha256"][name] != row["marked_elf_sha256"][name]
                for name in LIBRARIES), "causal_receipt_elf_unchanged")
    clean = package_payload_bytes(package_bodies(packages_tar)[PACKAGE])
    require(row["clean_elf_sha256"] == {
        name: digest(body) for name, body in clean.items()
    }, "causal_receipt_clean_elf_package_binding")
    tokens = {name: marker(name, sha, str(run_id), str(attempt))
              for name in SOURCES}
    marked = {lib: files[filename] for lib, filename in ELF_EXPORTS.items()}
    marked_package_payload = package_payload_bytes(files[MARKED_EXPORT])
    require(marked_package_payload == marked,
            "causal_receipt_marked_package_elf_binding")
    require(row["marked_elf_sha256"] == {
        name: digest(body) for name, body in marked.items()
    }, "causal_receipt_marked_elf_bytes")
    for lib in LIBRARIES:
        require(all(token not in clean[lib] for token in tokens.values()),
                "causal_receipt_marker_in_clean_elf")
        marked_elf_symbols(marked[lib], tokens)
    return row


def compare(first, second, first_meta, second_meta, *, first_id, first_digest,
            second_id, second_digest, sha, run_id, attempt, repository,
            expected_ref, expected_event, expected_context, expected_inputs,
            expected_toolchain):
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
    snapshot_receipt(a, "authentication-snapshot.json", "authentication", {
        "toolchain.txt", "full-packages.txt", "binaries.sha256",
        "authentication-journals.tar",
    })
    snapshot_receipt(b, "snapshot.json", "independent", {
        "toolchain.txt", "full-packages.txt", "binaries.sha256", "packages.tar",
        "causal-probe.json", "causal-libexpat.so", "causal-libexpatw.so",
        MARKED_EXPORT,
    })
    require(strict_json(a["authentication-status.json"]) == {
        "frontend_exit": 0, "product_qualified": False,
    }, "authentication_frontend_status")
    require(strict_json(a["authentication-cleanup.json"]) == {
        "schema": "pamolive.expat-authentication-cleanup/1",
        "state": "REMOVED_ACKNOWLEDGED_CID", "oom_killed": False,
        "child_exit": 0, "running_before_cleanup": False,
        "product_qualified": False,
    }, "authentication_cleanup_status")
    authentication_journals(a["authentication-journals.tar"])
    run_identity(a["run.json"], sha=sha, run_id=run_id, attempt=attempt,
                 job="expat4-linux", repository=repository,
                 expected_ref=expected_ref, expected_event=expected_event)
    run_identity(b["run.json"], sha=sha, run_id=run_id, attempt=attempt,
                 job="expat4-independent", repository=repository,
                 expected_ref=expected_ref, expected_event=expected_event)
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
    log = b["independent.log"]
    require(0 < len(log) <= LIMITS["independent.log"], "second_build_log")
    require(strict_json(b["build-status.json"]) == {
        "schema": "pamolive.expat-independent-build-status/1",
        "build_succeeded": True, "frontend_exit": 0,
        "log_bytes": len(log), "log_over_budget": False,
        "product_qualified": False,
    }, "second_build_status")
    require(strict_json(b["cleanup.json"]) == {
        "schema": "pamolive.expat-independent-cleanup/1",
        "state": "REMOVED_ACKNOWLEDGED_CID",
        "oom_killed": False, "child_exit": 0,
        "running_before_cleanup": False, "product_qualified": False,
    }, "second_cleanup_status")
    observed = verify_evidence(a["native-evidence.tar"])
    first_package_tar = next(body for item, body in members(
        a["native-evidence.tar"], MAX_OUTER, outer=True
    ) if item.name == "build/packages.tar")
    second_observed = verify_package_tar(b["packages.tar"])
    left = package_bodies(first_package_tar)
    right = package_bodies(b["packages.tar"])
    require(set(left) == set(right) == set(PINS), "package_pair_closure")
    require(all(left[name] == right[name] for name in PINS), "package_byte_difference")
    probe = causal_receipt(b["causal-probe.json"], sha=sha, run_id=run_id,
                           attempt=attempt, packages_tar=b["packages.tar"],
                           observed=observed, files=b)
    return {
        "schema": "pamolive.expat-independent-byte-compare/2",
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
        "causal_probe_receipt_sha256": digest(b["causal-probe.json"]),
        "causal_probe_elf_bytes_reverified": True,
        "marked_package_payload_reverified": True,
        "source_files_compiled_observed": probe["source_files_compiled_observed"],
        "byte_equal": True,
        "reproducible_under_recorded_tcb": False,
        "source_to_binary_proved": False,
        "product_qualified": False,
        "fixed4_admitted": False,
        "authorizes_exception": False,
        "publication_authorized": False,
    }


if __name__ == "__main__":
    require(len(sys.argv) == 18, "usage_compare_17_arguments")
    (first_zip, second_zip, first_meta, second_meta, first_id, first_digest,
     second_id, second_digest, sha, run_id, attempt, repository,
     expected_ref, expected_event, context, inputs, output) = sys.argv[1:]
    result = compare(
        read_regular(first_zip, MAX_FIRST_ZIP),
        read_regular(second_zip, MAX_SECOND_ZIP),
        cli_metadata(first_meta),
        cli_metadata(second_meta),
        first_id=int(first_id), first_digest=first_digest,
        second_id=int(second_id), second_digest=second_digest,
        sha=sha, run_id=int(run_id), attempt=int(attempt), repository=repository,
        expected_ref=expected_ref, expected_event=expected_event,
        expected_context=read_regular(context, MAX_SMALL),
        expected_inputs=read_regular(inputs, MAX_SMALL),
        expected_toolchain=TOOLCHAIN_PIN,
    )
    with Path(output).open("x", encoding="utf-8") as stream:
        json.dump(result, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write("\n")
