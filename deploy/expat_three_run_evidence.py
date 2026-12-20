"""Correlate private Expat pair, R3 and product DATA without admission.

The GitHub API supplies run and artifact identities. This replays the pair
validator and compares downloaded package/ELF bodies. The product bytes are
still an export made by the product CI, not an independent OCI re-extraction.
"""

import argparse
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

from deploy import expat_github_artifacts as github
from deploy import expat_product_bytes_compare as bodies
from deploy.expat_archive_target_reader import TARGETS

PAIR_WORKFLOW = ".github/workflows/expat-141596-debian-pair.yml"
BRANCH = "agent/expat-causal-proof-20261209"
PAIR_NAMES = (
    "context.json",
    "image-id.txt",
    "red/red.json",
    "green/green.json",
    "green/libexpat1_2.10.0-1+pamolive5_amd64.deb",
    "green/libexpat1-dev_2.10.0-1+pamolive5_amd64.deb",
    "pair.json",
)
PRODUCT_PREFIX = "pamolive-image-security/expat-product-bytes/"
PRODUCT_NAMES = tuple(PRODUCT_PREFIX + name for name in (
    *bodies.NAMES, "manifest.json", "second-pass.json",
))
PRODUCT_CONTEXT = "pamolive-committed-context.json"
PRODUCT_TAR_RECEIPT = (
    "pamolive-image-security/expat-external-tar-crosscheck.json"
)
R3_CONTEXT = "committed-context.json"
R3_PACKAGES = "packages.tar"
R3_RUN = "run.json"
IMAGE_ID = re.compile(r"sha256:[a-f0-9]{64}\Z")
REPLAY_FILES = (
    "deploy/build_recipe.py",
    "deploy/expat-141596-counter/verify_debian_pair_141596.py",
    "deploy/expat_deb_payload.py",
    "deploy/krb5_inventory.py",
    "deploy/krb5_official.py",
    "deploy/krb5_u2_backport.py",
    "deploy/qualify_image_scan.py",
    "deploy/qualified_image.py",
)
MAX_LOCAL_SOURCE = 2 * 1024**2


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def strict_json(raw, maximum=256 * 1024):
    return github.receipts.strict_json(raw, maximum)


def local_source_bytes(path):
    """Hash a bounded, unchanged local regular file without following links."""
    path = Path(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and before.st_size <= MAX_LOCAL_SOURCE,
            "three_run_local_tcb_file")
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                         | getattr(os, "O_BINARY", 0))
    try:
        opened = os.fstat(descriptor)
        identity = file_identity(before)
        require(identity == file_identity(opened),
                "three_run_local_tcb_changed")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read(MAX_LOCAL_SOURCE + 1)
        after = os.fstat(descriptor)
        current = path.lstat()
        require(len(raw) == before.st_size
                and identity == file_identity(after) == file_identity(current),
                "three_run_local_tcb_changed")
        return raw
    finally:
        os.close(descriptor)


def file_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns,
            info.st_ctime_ns if os.name == "posix" else None)


def snapshot_namespace(root, expected):
    """Reject extra import sources, bytecode caches and links in the snapshot."""
    root = Path(root)
    require(root.is_dir() and not root.is_symlink(),
            "three_run_snapshot_directory")
    expected_dirs = set()
    for name in expected:
        parent = Path(name).parent
        while str(parent) != ".":
            expected_dirs.add(parent.as_posix())
            parent = parent.parent
    pending = [root]
    seen_files = set()
    seen_dirs = set()
    count = 0
    while pending:
        directory = pending.pop()
        with os.scandir(directory) as stream:
            for entry in stream:
                count += 1
                require(count <= 128, "three_run_snapshot_budget")
                relative = Path(entry.path).relative_to(root).as_posix()
                require(not entry.is_symlink(), "three_run_snapshot_extra")
                if entry.is_dir(follow_symlinks=False):
                    require(relative in expected_dirs
                            and relative not in seen_dirs,
                            "three_run_snapshot_extra")
                    seen_dirs.add(relative)
                    pending.append(Path(entry.path))
                else:
                    require(entry.is_file(follow_symlinks=False)
                            and relative in expected
                            and relative not in seen_files,
                            "three_run_snapshot_extra")
                    seen_files.add(relative)
    require(seen_files == expected and seen_dirs == expected_dirs,
            "three_run_snapshot_closure")


def pin_local_replay_tcb(context, *, root=None, snapshot=None, closed=False):
    """Bind the replay verifier's local Python source set to the run context."""
    root = Path(root) if root is not None else Path(__file__).resolve().parents[1]
    files = context.get("files") if type(context) is dict else None
    require(type(files) is dict, "three_run_context_files")
    lab = root / "deploy/expat-remediation"
    require(lab.is_dir() and not lab.is_symlink(),
            "three_run_local_tcb_directory")
    lab_files = sorted(lab.glob("*.py"))
    require(20 <= len(lab_files) <= 100
            and all(item.parent == lab and not item.is_symlink()
                    for item in lab_files), "three_run_local_tcb_directory")
    paths = [root / name for name in REPLAY_FILES] + lab_files
    if snapshot is not None:
        snapshot = Path(snapshot)
        snapshot.mkdir(mode=0o700)
    pinned = {}
    for path in paths:
        relative = path.relative_to(root).as_posix()
        require(relative in files and type(files[relative]) is str
                and re.fullmatch(r"[a-f0-9]{64}", files[relative]),
                "three_run_local_tcb_missing_pin")
        raw = local_source_bytes(path)
        observed = hashlib.sha256(raw).hexdigest()
        require(observed == files[relative], "three_run_local_tcb_mismatch")
        if snapshot is not None:
            copied = snapshot / relative
            copied.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with copied.open("xb") as stream:
                stream.write(raw)
            require(hashlib.sha256(local_source_bytes(copied)).hexdigest()
                    == observed, "three_run_snapshot_mismatch")
        pinned[relative] = observed
    if snapshot is not None:
        snapshot_namespace(snapshot, set(pinned))
    if closed:
        snapshot_namespace(root, set(pinned))
    return {
        "files": len(pinned),
        "sha256": github.digest(json.dumps(pinned, sort_keys=True).encode()),
    }


def pair_run_identity(raw, *, run_id, revision):
    row = strict_json(raw, 1024 * 1024)
    repository = row.get("repository") if type(row) is dict else None
    require(type(row) is dict and type(row.get("id")) is int
            and row["id"] == run_id and row.get("head_sha") == revision
            and row.get("head_branch") == BRANCH
            and type(repository) is dict
            and repository.get("full_name") == github.REPOSITORY
            and type(repository.get("id")) is int
            and row.get("status") == "completed"
            and row.get("conclusion") == "success"
            and row.get("event") == "push"
            and row.get("path") == PAIR_WORKFLOW
            and type(row.get("run_attempt")) is int
            and row["run_attempt"] > 0, "three_run_pair_identity")
    return row


def read_pair(raw, artifact):
    """Use the bounded ZIP reader and require a closed seven-member bundle."""
    result = {}
    for offset in range(0, len(PAIR_NAMES), 3):
        result.update(github.zip_members(
            raw, artifact=artifact, wanted=PAIR_NAMES[offset:offset + 3],
        ))
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        names = archive.namelist()
    require(len(names) == len(PAIR_NAMES) and set(names) == set(PAIR_NAMES),
            "three_run_pair_namespace")
    require(IMAGE_ID.fullmatch(result["image-id.txt"].decode("ascii").strip()),
            "three_run_pair_prepared_image")
    return result


def read_product(raw, artifact):
    wanted = (*PRODUCT_NAMES, PRODUCT_CONTEXT, PRODUCT_TAR_RECEIPT)
    result = {}
    for offset in range(0, len(wanted), 3):
        result.update(github.zip_members(
            raw, artifact=artifact, wanted=wanted[offset:offset + 3],
        ))
    return result


def bind_external_tar_receipt(raw, product_files, comparison, *, revision):
    """Check the product TAR receipt against four exported bodies, without promotion."""
    row = strict_json(raw, 64 * 1024)
    require(type(row) is dict and set(row) == {
        "schema", "revision", "image_id", "archive_sha256",
        "tar_implementation", "objects", "empty_layers",
        "independent_tar_implementation", "independent_runner_or_transport",
        "source_to_binary_proved", "product_qualified",
        "publication_authorized", "four_exported_bodies_equal",
    }, "three_run_tar_shape")
    require(row["schema"] == "pamolive.expat-external-tar-crosscheck/1"
            and row["revision"] == revision
            and row["image_id"] == comparison["image_id"]
            and row["archive_sha256"]
            == comparison["archive_sha256_claimed_by_product_receipt"]
            and type(row["tar_implementation"]) is str
            and 0 < len(row["tar_implementation"]) <= 128
            and type(row["empty_layers"]) is int
            and 0 <= row["empty_layers"] <= 128,
            "three_run_tar_identity")
    require(row["independent_tar_implementation"] is True
            and row["independent_runner_or_transport"] is False
            and row["four_exported_bodies_equal"] is True
            and all(row[name] is False for name in (
                "source_to_binary_proved", "product_qualified",
                "publication_authorized",
            )), "three_run_tar_authority")
    objects = row["objects"]
    require(type(objects) is dict and set(objects) == set(TARGETS),
            "three_run_tar_objects")
    for name, path in TARGETS.items():
        item = objects[name]
        body = product_files[PRODUCT_PREFIX + name]
        require(type(item) is dict
                and set(item) == {"path", "bytes", "sha256"}
                and item["path"] == path
                and type(item["bytes"]) is int
                and item["bytes"] == len(body)
                and 0 < len(body) <= bodies.MAX_MEMBER
                and item["sha256"] == github.digest(body),
                "three_run_tar_objects")
    return github.digest(raw)


def replay_pair(members, directory, source_root):
    """Run the established pair validator on the exact downloaded bytes."""
    root = Path(directory)
    root.mkdir()
    red = root / "red.json"
    green = root / "green.json"
    packages = root / "green"
    output = root / "replayed-pair.json"
    packages.mkdir()
    red.write_bytes(members["red/red.json"])
    green.write_bytes(members["green/green.json"])
    for name in bodies.PACKAGE_NAMES:
        (packages / name).write_bytes(members["green/" + name])
    script = (Path(source_root)
              / "deploy/expat-141596-counter/verify_debian_pair_141596.py")
    try:
        process = subprocess.run(
            [sys.executable, "-I", "-B", "-S", str(script),
             str(red), str(green), str(packages), str(output)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=30, check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise ValueError("three_run_pair_replay_unavailable") from error
    require(process.returncode == 0 and output.is_file()
            and not output.is_symlink() and output.stat().st_size <= 64 * 1024,
            "three_run_pair_replay_failed")
    replayed = output.read_bytes()
    require(replayed == members["pair.json"], "three_run_pair_replay_mismatch")
    result = strict_json(replayed, 64 * 1024)
    require(type(result) is dict
            and result.get("schema") == "pamolive.expat-141596-debian-pair/1"
            and result.get("diagnostic_only") is True
            and all(result.get(field) is False for field in (
                "source_to_binary_proved", "product_qualified",
                "advisory_admitted", "publication_authorized",
            )), "three_run_pair_authority")
    return result


def bind_pair_bodies(pair_files, pair_receipt, packages, product_files):
    """Require both green packages and both active ELF bodies to match."""
    require(all(pair_files["green/" + name] == packages[name]
                for name in bodies.PACKAGE_NAMES),
            "three_run_pair_r3_package_bytes")
    elves = pair_receipt["green_libraries_sha256"]
    require(type(elves) is dict and set(elves) == {"narrow", "wide"}
            and elves["narrow"] == github.digest(
                product_files[PRODUCT_PREFIX + "libexpat.so.1.13.1"])
            and elves["wide"] == github.digest(
                product_files[PRODUCT_PREFIX + "libexpatw.so.1.13.1"]),
            "three_run_pair_product_elf_bytes")


def correlate(pair_run_raw, r3_run_raw, product_run_raw, pair_list_raw,
              r3_list_raw, product_list_raw, pair_zip, independent_zip,
              compare_zip, product_zip, *, pair_id, r3_id, product_id,
              revision):
    """Bind three authenticated runs and four artifacts, but grant no VEX."""
    require(type(revision) is str and github.receipts.REVISION.fullmatch(revision)
            and len({pair_id, r3_id, product_id}) == 3
            and all(type(value) is int and value > 0 for value in (
                pair_id, r3_id, product_id,
            )), "three_run_expected_identity")
    pair = pair_run_identity(pair_run_raw, run_id=pair_id, revision=revision)
    r3 = github.run_identity(r3_run_raw, run_id=r3_id, revision=revision,
                             branch=BRANCH, comparison=True)
    product = github.run_identity(
        product_run_raw, run_id=product_id, revision=revision,
        branch=BRANCH, comparison=False,
    )
    pair_artifact = github.artifact_identity(
        pair_list_raw, run=pair,
        expected_name=(f"expat-141596-debian-pair-{revision}-{pair_id}-"
                       f"{pair['run_attempt']}"),
    )
    independent_artifact = github.artifact_identity(
        r3_list_raw, run=r3,
        expected_name=(f"expat4-independent-{revision}-{r3_id}-"
                       f"{r3['run_attempt']}"),
    )
    compare_artifact = github.artifact_identity(
        r3_list_raw, run=r3,
        expected_name=(f"expat4-byte-compare-{revision}-{r3_id}-"
                       f"{r3['run_attempt']}"),
    )
    product_artifact = github.artifact_identity(
        product_list_raw, run=product,
        expected_name=(f"pamolive-image-security-{product_id}-"
                       f"{product['run_attempt']}"),
    )
    require(len({row["id"] for row in (
        pair_artifact, independent_artifact, compare_artifact, product_artifact,
    )}) == 4, "three_run_artifacts_distinct")
    pair_files = read_pair(pair_zip, pair_artifact)
    independent_files = github.zip_members(
        independent_zip, artifact=independent_artifact,
        wanted=(R3_PACKAGES, R3_CONTEXT, R3_RUN),
    )
    compare_files = github.zip_members(
        compare_zip, artifact=compare_artifact,
        wanted=(github.COMPARE_MEMBER,),
    )
    product_files = read_product(product_zip, product_artifact)
    comparison = github.correlate(
        r3_run_raw, product_run_raw, r3_list_raw, product_list_raw,
        compare_zip, product_zip, comparison_id=r3_id, product_id=product_id,
        revision=revision, branch=BRANCH,
    )
    tar_receipt_sha256 = bind_external_tar_receipt(
        product_files[PRODUCT_TAR_RECEIPT], product_files, comparison,
        revision=revision,
    )
    require(pair_files["context.json"] == independent_files[R3_CONTEXT]
            == product_files[PRODUCT_CONTEXT], "three_run_context_mismatch")
    context = strict_json(pair_files["context.json"], 512 * 1024)
    require(type(context) is dict
            and context.get("schema") == "pamolive.committed-build-context.v1"
            and context.get("revision") == revision
            and context.get("recipe_bound") is False,
            "three_run_context_identity")
    independent_run = strict_json(independent_files[R3_RUN])
    require(type(independent_run) is dict
            and independent_run.get("GITHUB_SHA") == revision
            and independent_run.get("GITHUB_RUN_ID") == str(r3_id)
            and independent_run.get("GITHUB_RUN_ATTEMPT")
            == str(r3["run_attempt"])
            and independent_run.get("GITHUB_JOB") == "expat4-independent"
            and independent_run.get("GITHUB_REPOSITORY") == github.REPOSITORY
            and independent_run.get("GITHUB_REF") == "refs/heads/" + BRANCH
            and independent_run.get("GITHUB_EVENT_NAME")
            == "workflow_dispatch", "three_run_independent_run")
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        snapshot = root / "replay-source"
        local_tcb = pin_local_replay_tcb(context, snapshot=snapshot)
        pair_receipt = replay_pair(pair_files, root / "pair", snapshot)
        require(pin_local_replay_tcb(context, root=snapshot, closed=True)
                == local_tcb,
                "three_run_snapshot_changed")
        export = root / "product"
        export.mkdir()
        for name in (*bodies.NAMES, "manifest.json", "second-pass.json"):
            (export / name).write_bytes(product_files[PRODUCT_PREFIX + name])
        r3_tar = root / "packages.tar"
        r3_tar.write_bytes(independent_files[R3_PACKAGES])
        compare_json = root / "compare.json"
        compare_json.write_bytes(compare_files[github.COMPARE_MEMBER])
        body_result = bodies.compare(export, r3_tar, compare_json)
        packages, _ = bodies.clean_packages(r3_tar)
    bind_pair_bodies(pair_files, pair_receipt, packages, product_files)
    require(body_result["revision"] == revision
            and body_result["product_run_id_claimed_by_export"] == product_id
            and body_result["product_run_attempt_claimed_by_export"]
            == product["run_attempt"]
            and body_result["r3_run_id_claimed_by_comparison"] == r3_id
            and body_result["r3_run_attempt_claimed_by_comparison"]
            == r3["run_attempt"]
            and body_result["image_id_claimed_by_export"]
            == comparison["image_id"]
            and body_result["exported_bytes_equal_to_r3"] is True,
            "three_run_body_identity")
    return {
        "schema": "pamolive.expat-three-run-correlation/1",
        "repository": github.REPOSITORY,
        "revision": revision,
        "branch": BRANCH,
        "run_ids": {"pair": pair_id, "r3": r3_id, "product": product_id},
        "artifact_ids": {
            "pair": pair_artifact["id"],
            "r3_independent": independent_artifact["id"],
            "r3_compare": compare_artifact["id"],
            "product": product_artifact["id"],
        },
        "artifact_zip_sha256": {
            "pair": github.digest(pair_zip),
            "r3_independent": github.digest(independent_zip),
            "r3_compare": github.digest(compare_zip),
            "product": github.digest(product_zip),
        },
        "context_sha256": github.digest(pair_files["context.json"]),
        "local_replay_tcb": local_tcb,
        "image_id_claimed_by_product_ci": comparison["image_id"],
        "run_metadata_correlated": True,
        "artifact_zip_digests_verified": True,
        "pair_receipt_replayed": True,
        "pair_replay_sources_bound_to_context": True,
        "pair_replay_from_private_snapshot": True,
        "pair_green_to_r3_packages_byte_equal": True,
        "pair_green_to_product_elf_byte_equal": True,
        "r3_to_product_four_bodies_equal": True,
        "external_tar_receipt_correlated": True,
        "external_tar_receipt_sha256": tar_receipt_sha256,
        "independent_oci_reextraction": False,
        "source_to_binary_proved": False,
        "advisory_admitted": False,
        "product_qualified": False,
        "publication_authorized": False,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--pair-run-id", type=int, required=True)
    parser.add_argument("--r3-run-id", type=int, required=True)
    parser.add_argument("--product-run-id", type=int, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    prefix = f"repos/{github.REPOSITORY}/actions"
    runs = [github.api(f"{prefix}/runs/{run_id}") for run_id in (
        args.pair_run_id, args.r3_run_id, args.product_run_id,
    )]
    listings = [github.api(f"{prefix}/runs/{run_id}/artifacts?per_page=100")
                for run_id in (args.pair_run_id, args.r3_run_id,
                               args.product_run_id)]
    pair = pair_run_identity(
        runs[0], run_id=args.pair_run_id, revision=args.revision,
    )
    r3 = github.run_identity(
        runs[1], run_id=args.r3_run_id, revision=args.revision,
        branch=BRANCH, comparison=True,
    )
    product = github.run_identity(
        runs[2], run_id=args.product_run_id, revision=args.revision,
        branch=BRANCH, comparison=False,
    )
    names = (
        (0, f"expat-141596-debian-pair-{args.revision}-"
         f"{args.pair_run_id}-{pair['run_attempt']}"),
        (1, f"expat4-independent-{args.revision}-"
         f"{args.r3_run_id}-{r3['run_attempt']}"),
        (1, f"expat4-byte-compare-{args.revision}-"
         f"{args.r3_run_id}-{r3['run_attempt']}"),
        (2, f"pamolive-image-security-{args.product_run_id}-"
         f"{product['run_attempt']}"),
    )
    artifacts = [github.artifact_identity(
        listings[index], run=(pair, r3, product)[index], expected_name=name,
    ) for index, name in names]
    zips = [github.api(f"{prefix}/artifacts/{artifact['id']}/zip")
            for artifact in artifacts]
    result = correlate(
        *runs, *listings, *zips,
        pair_id=args.pair_run_id, r3_id=args.r3_run_id,
        product_id=args.product_run_id, revision=args.revision,
    )
    with args.output.open("xb") as stream:
        stream.write((json.dumps(result, sort_keys=True) + "\n").encode())


if __name__ == "__main__":
    main()
