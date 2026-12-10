"""Check private Debian Expat red/green receipts without admitting a CVE."""

import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "deploy/expat-remediation"))

import build_debian  # noqa: E402
import new_advisory_candidate as recent  # noqa: E402

from deploy.expat_deb_payload import package  # noqa: E402

SCHEMA = "pamolive.expat-141596-debian-pair-role/1"
RESULT_SCHEMA = "pamolive.expat-141596-debian-pair/1"
SOURCE_PATH = "/expat-packages/work/expat-2.10.0"
ELF_DIR = "/usr/lib/x86_64-linux-gnu/"
DIFFERENCES = {
    name for name in recent.PATCH_STEPS[2]["files"]
}
EXPECTED = {
    "wellformed": {"status": "ok", "error": "none", "text": "abZcdefZg"},
    "malformed": {"status": "error", "error": "unclosed_cdata_section",
                  "text": "abZ"},
}


def need(value, code):
    if not value:
        raise ValueError(code)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def unique_object(pairs):
    need(len(pairs) == len({key for key, _ in pairs}), "pair_duplicate_json_key")
    return dict(pairs)


def load_receipt(path):
    path = Path(path)
    need(path.is_file() and not path.is_symlink() and path.stat().st_size <= 256 * 1024,
         "pair_receipt_budget")
    value = json.loads(path.read_bytes(), object_pairs_hook=unique_object)
    need(type(value) is dict and value.get("schema") == SCHEMA,
         "pair_receipt_schema")
    return value


def verify_role(row, role):
    need(row.get("role") == role and row.get("builder") == "build_debian.build_package"
         and row.get("source_path") == SOURCE_PATH,
         "pair_role_or_recipe")
    need(row.get("authenticated_materials") is True
         and row.get("patch_1545_sha256") == recent.PATCH_STEPS[2]["sha256"]
         and row.get("patch_1545_applied") is (role == "green"),
         "pair_patch_identity")
    need(row.get("red_changelog_reuses_production_seven_patch_text") is (role == "red"),
         "pair_synthetic_changelog_disclosure")
    for name in ("diagnostic_only", "source_to_binary_proved", "product_qualified",
                 "advisory_admitted", "publication_authorized"):
        need(row.get(name) is (name == "diagnostic_only"), "pair_authority")
    packages = row.get("package_sha256")
    need(type(packages) is dict and set(packages) == {"libexpat1", "libexpat1-dev"}
         and all(type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value)
                 for value in packages.values()),
         "pair_package_shape")
    libraries = row.get("libraries")
    need(type(libraries) is dict and set(libraries) == {"narrow", "wide"},
         "pair_libraries_shape")
    for variant, base in (("narrow", "libexpat"), ("wide", "libexpatw")):
        library = libraries[variant]
        need(type(library) is dict and library.get("path") ==
             "/expat-packages/installed" + ELF_DIR + base + ".so.1.13.1"
             and re.fullmatch(r"[a-f0-9]{64}", library.get("sha256", "")),
             "pair_library_identity")
    observations = row.get("observations")
    need(type(observations) is list and len(observations) == 2
         and {item.get("variant") for item in observations} == {"narrow", "wide"},
         "pair_observation_shape")
    for item in observations:
        variant = item["variant"]
        need(item.get("library_path") == libraries[variant]["path"]
             and item.get("library_sha256") == libraries[variant]["sha256"]
             and type(item.get("binary_sha256")) is str
             and re.fullmatch(r"[a-f0-9]{64}", item["binary_sha256"]),
             "pair_observation_library")
        process = item.get("process", {})
        need(type(process) is dict
             and set(process) == {"spawn_attempted", "pid", "returncode", "reason",
                                  "exception_type", "killed_owned_child",
                                  "owned_child_reaped", "drains_complete",
                                  "cleanup_exception_type", "stdout_bytes", "stderr_bytes"}
             and process.get("spawn_attempted") is True
             and type(process.get("pid")) is int and 0 < process["pid"] <= 2**31
             and process.get("owned_child_reaped") is True
             and process.get("drains_complete") is True
             and process.get("killed_owned_child") is False
             and process.get("exception_type") is None
             and process.get("cleanup_exception_type") is None,
             "pair_process_incomplete")
        if role == "red":
            difference = item.get("difference")
            expected_stderr = f"CVE-2026-141596 wellformed: {difference}"
            need(item.get("case") == "wellformed"
                 and difference in {
                     "parser status or error mismatch", "callback text mismatch"}
                 and item.get("oracle_stderr") == expected_stderr
                 and len(expected_stderr) <= 128
                 and process.get("returncode") == 1
                 and process.get("reason") == "nonzero_exit"
                 and process.get("stdout_bytes") == 0
                 and process.get("stderr_bytes") == len(expected_stderr) + 1,
                 "pair_red_semantics")
        else:
            base = "libexpat" if variant == "narrow" else "libexpatw"
            alias = "/expat-packages/installed" + ELF_DIR + base + ".so.1"
            need(item.get("cases") == EXPECTED and process.get("returncode") == 0
                 and process.get("reason") is None
                 and type(process.get("stdout_bytes")) is int
                 and 1 <= process["stdout_bytes"] <= 4096
                 and process.get("stderr_bytes") == 0
                 and item.get("oracle_library_path") in
                 {libraries[variant]["path"], alias},
                 "pair_green_semantics")
    return packages, libraries


def compare_trees(red_tree, green_tree):
    need(type(red_tree) is dict and type(green_tree) is dict
         and 100 <= len(red_tree) <= 5000 and set(red_tree) == set(green_tree),
         "pair_source_tree_closure")
    changed = {name for name in red_tree if red_tree[name] != green_tree[name]}
    need(changed == DIFFERENCES, "pair_source_only_1545")
    for name, pins in recent.PATCH_STEPS[2]["files"].items():
        need(red_tree[name] == "file:" + pins["pre_sha256"]
             and green_tree[name] == "file:" + pins["post_sha256"],
             "pair_source_target_pin")
    return {"files": len(red_tree), "changed": sorted(changed),
            "red_tree_sha256": digest(json.dumps(red_tree, sort_keys=True).encode()),
            "green_tree_sha256": digest(json.dumps(green_tree, sort_keys=True).encode())}


def verify_green_packages(green, folder):
    folder = Path(folder)
    packages = {}
    for name in ("libexpat1", "libexpat1-dev"):
        path = folder / f"{name}_{build_debian.VERSION}_amd64.deb"
        need(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= 1024**2,
             "pair_green_package_budget")
        raw = path.read_bytes()
        need(digest(raw) == green["package_sha256"][name],
             "pair_green_package_hash")
        packages[name] = package(raw, name)
    runtime = packages["libexpat1"]
    sdk = packages["libexpat1-dev"]
    for variant, base in (("narrow", "libexpat"), ("wide", "libexpatw")):
        target = base + ".so.1.13.1"
        row = runtime.get(ELF_DIR + target, {})
        need(row.get("type") == "file"
             and row.get("sha256") == green["libraries"][variant]["sha256"],
             "pair_green_elf_bytes")
        need(runtime.get(ELF_DIR + base + ".so.1") ==
             {"type": "symlink", "target": target}
             and sdk.get(ELF_DIR + base + ".so") ==
             {"type": "symlink", "target": target},
             "pair_green_library_aliases")


def verify(red_path, green_path, green_folder):
    red, green = load_receipt(red_path), load_receipt(green_path)
    red_packages, red_libraries = verify_role(red, "red")
    green_packages, green_libraries = verify_role(green, "green")
    need(red.get("oracle_sha256") == green.get("oracle_sha256")
         and re.fullmatch(r"[a-f0-9]{64}", red["oracle_sha256"]),
         "pair_oracle_hash")
    need(red_packages["libexpat1"] != green_packages["libexpat1"]
         and all(red_libraries[name]["sha256"] != green_libraries[name]["sha256"]
                 for name in ("narrow", "wide")),
         "pair_red_green_artifact_difference")
    tree = compare_trees(red.get("source_tree"), green.get("source_tree"))
    verify_green_packages(green, green_folder)
    return {"schema": RESULT_SCHEMA, "source_pair": tree,
            "green_package_sha256": green_packages,
            "green_libraries_sha256": {
                name: row["sha256"] for name, row in green_libraries.items()},
            "red_package_sha256": red_packages,
            "red_libraries_sha256": {
                name: row["sha256"] for name, row in red_libraries.items()},
            "oracle_sha256": red["oracle_sha256"],
            "diagnostic_only": True, "source_to_binary_proved": False,
            "product_qualified": False, "advisory_admitted": False,
            "publication_authorized": False}


def main(argv):
    need(len(argv) == 4, "usage_red_green_folder_output")
    result = verify(argv[0], argv[1], argv[2])
    output = Path(argv[3])
    need(not output.exists() and output.parent.is_dir(), "pair_output_new")
    with output.open("xb") as stream:
        stream.write((json.dumps(result, sort_keys=True, indent=2) + "\n").encode())
    return result


if __name__ == "__main__":
    main(sys.argv[1:])
