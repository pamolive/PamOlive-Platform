"""Correlate exact GitHub Expat and product artifacts without authorizing release.

GitHub API responses arrive over the caller's authenticated ``gh`` transport.
The resulting observation is not a signature, source-to-binary proof, or VEX.
"""

import argparse
import hashlib
import io
import json
import re
import stat
import subprocess
import zipfile
from pathlib import PurePosixPath

from deploy import expat_product_receipts as receipts

REPOSITORY = "pamolive/PamOlive-Platform"
COMPARE_WORKFLOW = ".github/workflows/expat4-linux-qualification.yml"
PRODUCT_WORKFLOW = ".github/workflows/ci.yml"
COMPARE_MEMBER = "compare.json"
PRODUCT_MEMBERS = (
    "pamolive-image-security/expat-image.json",
    "pamolive-image-security/policy-result.json",
)
MAX_ZIP = 16 * 1024 * 1024
MAX_MEMBERS = 1000
MAX_EXPANDED = 64 * 1024 * 1024
SHA = re.compile(r"[0-9a-f]{64}\Z")
ALLOWED_BRANCHES = frozenset({"main", "agent/expat-causal-proof-20261209"})


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def run_identity(raw, *, run_id, revision, branch, comparison):
    row = receipts.strict_json(raw, 1024 * 1024)
    repository = row.get("repository") if type(row) is dict else None
    require(type(row) is dict and type(row.get("id")) is int
            and row["id"] == run_id and row.get("head_sha") == revision
            and row.get("head_branch") == branch
            and type(repository) is dict
            and repository.get("full_name") == REPOSITORY
            and type(repository.get("id")) is int
            and row.get("status") == "completed"
            and type(row.get("run_attempt")) is int
            and row["run_attempt"] > 0, "github_run_identity")
    if comparison:
        require(row.get("path") == COMPARE_WORKFLOW
                and row.get("event") == "workflow_dispatch"
                and row.get("conclusion") == "success", "comparison_run_state")
    else:
        require(row.get("path") == PRODUCT_WORKFLOW
                and row.get("event") == "push"
                and row.get("conclusion") in {"success", "failure"},
                "product_run_state")
    return row


def artifact_identity(raw, *, run, expected_name):
    listing = receipts.strict_json(raw, 2 * 1024 * 1024)
    require(type(listing) is dict and type(listing.get("total_count")) is int
            and 0 <= listing["total_count"] <= 100
            and type(listing.get("artifacts")) is list
            and len(listing["artifacts"]) == listing["total_count"],
            "artifact_listing_incomplete")
    found = [row for row in listing["artifacts"]
             if type(row) is dict and row.get("name") == expected_name]
    require(len(found) == 1, "artifact_name_ambiguous")
    row = found[0]
    origin = row.get("workflow_run")
    require(type(row.get("id")) is int and row["id"] > 0
            and row.get("expired") is False
            and type(row.get("size_in_bytes")) is int
            and 0 < row["size_in_bytes"] <= MAX_ZIP
            and type(row.get("digest")) is str
            and row["digest"].startswith("sha256:")
            and SHA.fullmatch(row["digest"][7:])
            and type(origin) is dict
            and origin.get("id") == run["id"]
            and origin.get("head_sha") == run["head_sha"]
            and origin.get("head_branch") == run["head_branch"]
            and origin.get("repository_id") == run["repository"]["id"]
            and origin.get("head_repository_id") == run["repository"]["id"],
            "artifact_run_identity")
    return row


def zip_members(raw, *, artifact, wanted):
    require(type(raw) is bytes and len(raw) == artifact["size_in_bytes"]
            and digest(raw) == artifact["digest"][7:], "artifact_zip_digest")
    require(type(wanted) is tuple and 0 < len(wanted) <= 3,
            "wanted_members")
    try:
        archive = zipfile.ZipFile(io.BytesIO(raw))
        with archive:
            entries = archive.infolist()
            require(0 < len(entries) <= MAX_MEMBERS
                    and sum(item.file_size for item in entries) <= MAX_EXPANDED,
                    "zip_budget")
            names = set()
            for item in entries:
                name = item.filename
                path = PurePosixPath(name)
                mode = item.external_attr >> 16
                require(name not in names and name not in ("", ".")
                        and not name.startswith("/")
                        and "\\" not in name and ".." not in path.parts
                        and not path.is_absolute()
                        and path.as_posix() == name.rstrip("/")
                        and stat.S_IFMT(mode) in (0, stat.S_IFREG, stat.S_IFDIR)
                        and item.flag_bits & 1 == 0, "zip_member_unsafe")
                names.add(name)
            require(set(wanted) <= names, "zip_receipts_missing")
            if wanted == (COMPARE_MEMBER,):
                require(names == {COMPARE_MEMBER}, "comparison_zip_namespace")
            result = {}
            for name in wanted:
                item = archive.getinfo(name)
                limit = 1024 * 1024 if name == COMPARE_MEMBER else 2 * 1024 * 1024
                require(not item.is_dir()
                        and stat.S_IFMT(item.external_attr >> 16)
                        in (0, stat.S_IFREG)
                        and item.file_size <= limit,
                        "zip_receipt_size")
                result[name] = archive.read(item)
            return result
    except (OSError, zipfile.BadZipFile, RuntimeError) as error:
        raise ValueError("zip_invalid") from error


def correlate(compare_run_raw, product_run_raw, compare_list_raw,
              product_list_raw, compare_zip, product_zip, *, comparison_id,
              product_id, revision, branch="main"):
    """Return a bounded GitHub-metadata observation, never admission authority."""
    require(type(revision) is str and receipts.REVISION.fullmatch(revision)
            and type(comparison_id) is int and comparison_id > 0
            and type(product_id) is int and product_id > 0
            and comparison_id != product_id, "expected_run_ids")
    require(type(branch) is str and branch in ALLOWED_BRANCHES,
            "expected_branch")
    comparison = run_identity(compare_run_raw, run_id=comparison_id,
                              revision=revision, branch=branch, comparison=True)
    product = run_identity(product_run_raw, run_id=product_id,
                           revision=revision, branch=branch, comparison=False)
    compare_artifact = artifact_identity(
        compare_list_raw, run=comparison,
        expected_name=(f"expat4-byte-compare-{revision}-{comparison_id}-"
                       f"{comparison['run_attempt']}"),
    )
    product_artifact = artifact_identity(
        product_list_raw, run=product,
        expected_name=(f"pamolive-image-security-{product_id}-"
                       f"{product['run_attempt']}"),
    )
    left = zip_members(compare_zip, artifact=compare_artifact,
                       wanted=(COMPARE_MEMBER,))
    right = zip_members(product_zip, artifact=product_artifact,
                        wanted=PRODUCT_MEMBERS)
    compare_receipt = receipts.strict_json(left[COMPARE_MEMBER], 1024 * 1024)
    require(type(compare_receipt) is dict
            and compare_receipt.get("run_id") == comparison_id
            and compare_receipt.get("run_attempt") == comparison["run_attempt"],
            "comparison_attempt_mismatch")
    consistency = receipts.check(
        left[COMPARE_MEMBER], right[PRODUCT_MEMBERS[0]],
        right[PRODUCT_MEMBERS[1]], revision=revision,
    )
    result = {
        "schema": ("pamolive.expat-github-artifact-correlation/3"
                   if consistency["schema"].endswith("/2") else
                   "pamolive.expat-github-artifact-correlation/2"),
        "repository": REPOSITORY,
        "revision": revision,
        "branch": branch,
        "comparison_run_id": comparison_id,
        "product_run_id": product_id,
        "comparison_artifact_id": compare_artifact["id"],
        "product_artifact_id": product_artifact["id"],
        "comparison_artifact_zip_sha256": digest(compare_zip),
        "product_artifact_zip_sha256": digest(product_zip),
        "image_id": consistency["image_id"],
        "archive_sha256_claimed_by_product_receipt": consistency["archive_sha256"],
        "run_metadata_correlated": True,
        "artifact_zip_digests_verified": True,
        "receipt_consistency_verified": True,
        "oci_archive_reverified": False,
        "source_to_binary_proved": False,
        "product_qualified": False,
        "publication_authorized": False,
    }
    if consistency["schema"].endswith("/2"):
        result["marked_package_payload_reverified"] = True
    return result


def api(endpoint):
    try:
        result = subprocess.run(
            ["gh", "api", endpoint], check=True, capture_output=True, timeout=90,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise ValueError("github_api_unavailable") from error
    require(len(result.stdout) <= MAX_ZIP, "github_api_response_budget")
    return result.stdout


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--comparison-run-id", type=int, required=True)
    parser.add_argument("--product-run-id", type=int, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--branch", choices=sorted(ALLOWED_BRANCHES),
                        default="main")
    parser.add_argument("--output", required=True)
    args = parser.parse_args(argv)
    prefix = f"repos/{REPOSITORY}/actions"
    compare_run = api(f"{prefix}/runs/{args.comparison_run_id}")
    product_run = api(f"{prefix}/runs/{args.product_run_id}")
    comparison = run_identity(compare_run, run_id=args.comparison_run_id,
                              revision=args.revision, branch=args.branch,
                              comparison=True)
    product = run_identity(product_run, run_id=args.product_run_id,
                           revision=args.revision, branch=args.branch,
                           comparison=False)
    compare_list = api(f"{prefix}/runs/{args.comparison_run_id}/artifacts?per_page=100")
    product_list = api(f"{prefix}/runs/{args.product_run_id}/artifacts?per_page=100")
    compare_meta = artifact_identity(
        compare_list, run=comparison,
        expected_name=(f"expat4-byte-compare-{args.revision}-"
                       f"{args.comparison_run_id}-"
                       f"{comparison['run_attempt']}"),
    )
    product_meta = artifact_identity(
        product_list, run=product,
        expected_name=(f"pamolive-image-security-{args.product_run_id}-"
                       f"{product['run_attempt']}"),
    )
    compare_zip = api(f"{prefix}/artifacts/{compare_meta['id']}/zip")
    product_zip = api(f"{prefix}/artifacts/{product_meta['id']}/zip")
    report = correlate(compare_run, product_run, compare_list, product_list,
                       compare_zip, product_zip,
                       comparison_id=args.comparison_run_id,
                       product_id=args.product_run_id, revision=args.revision,
                       branch=args.branch)
    with open(args.output, "x", encoding="utf-8") as stream:
        json.dump(report, stream, sort_keys=True)
        stream.write("\n")


if __name__ == "__main__":
    main()
