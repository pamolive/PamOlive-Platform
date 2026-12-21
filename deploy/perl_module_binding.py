"""Bind the exact-image Perl path diagnostic to the isolated runtime probe.

This is a coverage check, not an exception or an exploitability decision.
"""

import json
import os
import re
import sys
from pathlib import Path, PurePosixPath

SCHEMA = "pamolive.perl-module-binding/1"
MODULE_PATH = "/usr/local/share/perl/5.40.1/Module/Load.pm"
MODULE_SHA256 = "9e5fdc4a9afe31243056c69a9bd1e6b642181697c9ea54e4c2f04b4d6d5f35a8"
CPAN_META_YAML_PATH = "/usr/local/share/perl/5.40.1/CPAN/Meta/YAML.pm"
CPAN_META_YAML_SHA256 = "0adc8e641a3b126b977b17c938a0b49e89935d8453880f012ca5c551c0b0060f"
SUFFIXES = (
    "/Pod/Text.pm", "/Archive/Tar.pm", "/Module/Load.pm",
    "/CPAN/Meta/YAML.pm",
)
STATUSES = {"present", "absent", "indeterminate"}


class BindingError(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise BindingError(reason)


def bind(metadata, policy, runtime):
    require(metadata.get("schema") == "pamolive.qualified-image/1", "metadata_schema")
    require(policy.get("schema") == "pamolive.image-scan-result.v1", "policy_schema")
    require(runtime.get("schema") == "pamolive.perl-module-runtime-observation.v1",
            "runtime_schema")
    image_id = metadata.get("image_id")
    archive = metadata.get("archive_sha256")
    require(isinstance(image_id, str) and
            re.fullmatch(r"sha256:[0-9a-f]{64}", image_id) and
            isinstance(archive, str) and re.fullmatch(r"[0-9a-f]{64}", archive),
            "image_identity")
    require(policy.get("config_id") == image_id and
            policy.get("input_sha256", {}).get("archive") == archive and
            runtime.get("image_config_id") == image_id and
            runtime.get("archive_sha256") == archive, "image_binding")
    diagnostic = policy.get("targeted_module_final_observations")
    require(isinstance(diagnostic, dict) and
            diagnostic.get("schema") == "pamolive.exact-image-module-paths/2" and
            diagnostic.get("scope") == "final_nodes_at_declared_image_paths_only" and
            diagnostic.get("runtime_absence_proven") is False and
            diagnostic.get("authorizes_exception") is False, "diagnostic_contract")
    roots = diagnostic.get("declared_roots")
    observed = runtime.get("inc_roots")
    require(isinstance(roots, list) and isinstance(observed, list) and
            len(roots) == len(observed) and 1 <= len(roots) <= 16 and
            all(isinstance(root, str) and root.startswith("/") and root != "/" and
                str(PurePosixPath(root)) == root and ".." not in PurePosixPath(root).parts
                for root in roots + observed) and
            len(set(roots)) == len(roots) and len(set(observed)) == len(observed) and
            set(roots) == set(observed), "inc_coverage")
    require(runtime.get("inc_complete") is True and
            runtime.get("perl_health") is True and
            runtime.get("status_valid") is True and
            runtime.get("perl_env_override_names") == [] and
            runtime.get("authorizes_exception") is False and
            runtime.get("module_load") == "present", "runtime_contract")
    repair = policy.get("perl_module_load_image_observation")
    require(isinstance(repair, dict) and
            repair.get("schema") == "pamolive.perl-module-load-exact-image-observation.v1" and
            repair.get("scope") == "final_archive_file_and_receipt_only" and
            repair.get("image_config_id") == image_id and
            repair.get("module_path") == MODULE_PATH and
            repair.get("module_sha256") == MODULE_SHA256 and
            repair.get("module_matches_pinned_source") is True and
            repair.get("receipt_matches_pinned_source") is True and
            repair.get("expected_final_footprint_observed") is True and
            repair.get("runtime_resolution_observed") is False and
            repair.get("authorizes_exception") is False, "repair_archive_identity")
    identity = runtime.get("module_load_identity")
    require(isinstance(identity, dict) and identity == {
        "path": MODULE_PATH, "version": "0.40", "sha256": MODULE_SHA256,
    }, "repair_runtime_identity")
    cpan_repair = policy.get("cpan_meta_yaml_image_observation")
    require(isinstance(cpan_repair, dict) and
            cpan_repair.get("schema") == "pamolive.cpan-meta-yaml-exact-image-observation.v1" and
            cpan_repair.get("scope") == "final_archive_file_and_receipt_only" and
            cpan_repair.get("image_config_id") == image_id and
            cpan_repair.get("module_path") == CPAN_META_YAML_PATH and
            cpan_repair.get("module_sha256") == CPAN_META_YAML_SHA256 and
            cpan_repair.get("module_matches_pinned_source") is True and
            cpan_repair.get("receipt_matches_pinned_source") is True and
            cpan_repair.get("expected_final_footprint_observed") is True and
            cpan_repair.get("runtime_resolution_observed") is False and
            cpan_repair.get("authorizes_exception") is False, "cpan_archive_identity")
    cpan_identity = runtime.get("cpan_meta_yaml_identity")
    require(isinstance(cpan_identity, dict) and cpan_identity == {
        "path": CPAN_META_YAML_PATH, "version": "0.021", "sha256": CPAN_META_YAML_SHA256,
    }, "cpan_runtime_identity")
    checks = diagnostic.get("checks")
    expected = {root + suffix for root in roots for suffix in SUFFIXES}
    require(isinstance(checks, list) and len(checks) == len(expected) and
            all(isinstance(row, dict) and row.get("path") in expected and
                row.get("status") in STATUSES for row in checks) and
            {row["path"] for row in checks} == expected, "path_coverage")
    return {
        "schema": SCHEMA,
        "archive_sha256": archive,
        "image_config_id": image_id,
        "inc_roots": len(roots),
        "module_paths": len(checks),
        "path_coverage_complete": True,
        "runtime_mounts_assessed": runtime.get("runtime_mounts_assessed") is True,
        "module_load": runtime["module_load"],
        "module_load_sha256": MODULE_SHA256,
        "module_load_matches_archive": True,
        "cpan_meta_yaml_sha256": CPAN_META_YAML_SHA256,
        "cpan_meta_yaml_matches_archive": True,
        "authorizes_exception": False,
    }


def no_duplicate_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate_json_key")
        result[key] = value
    return result


def read(path):
    raw = Path(path).read_bytes()
    require(0 < len(raw) <= 2 * 1024 * 1024, "input_size")
    value = json.loads(raw, object_pairs_hook=no_duplicate_pairs)
    require(isinstance(value, dict), "input_object")
    return value


def main(argv):
    require(len(argv) == 5, "arguments")
    metadata, policy, runtime = (read(path) for path in argv[1:4])
    output = Path(argv[4])
    receipt = bind(metadata, policy, runtime)
    os.umask(0o077)
    with output.open("x", encoding="ascii") as stream:
        json.dump(receipt, stream,
                  sort_keys=True, separators=(",", ":"))
        stream.write("\n")


if __name__ == "__main__":
    try:
        main(sys.argv)
    except (BindingError, OSError, TypeError, json.JSONDecodeError) as exc:
        raise SystemExit(f"perl_module_binding:{exc}") from exc
