"""Exact archive Expat DATA, using the existing bounded Docker-save reader."""

import argparse
import hashlib
import json
import os
import re
import stat
import tarfile
from pathlib import Path, PurePosixPath

from deploy import expat_deb_payload as deb_payload
from deploy import qualified_image as image
from deploy import qualify_image_scan as gate

PREFIX = "/usr/share/pamolive/expat4/"
PATHS = [
    PREFIX + name
    for name in (
        "before.json",
        "after/ABI.json",
        "python-xml-build.json",
        "source-rebuild.json",
        "snapshot.json",
        "runtime-product/RUNTIME.json",
        "source-audit.json",
        "sanitizer.json",
        "qualification.json",
    )
]
PATHS.append("/var/lib/dpkg/status")
MODULES = {
    "pyexpat": "/usr/local/lib/python3.12/lib-dynload/pyexpat.cpython-312-x86_64-linux-gnu.so",
    "_elementtree": (
        "/usr/local/lib/python3.12/lib-dynload/_elementtree.cpython-312-x86_64-linux-gnu.so"
    ),
}
KEYS = {"libexpat.so.1", "libexpatw.so.1", *MODULES}
PACKAGE_FILES = {
    "libexpat1": PREFIX + "packages/runtime/libexpat1_2.10.0-1+pamolive5_amd64.deb",
    "libexpat1-dev": PREFIX + "packages/sdk/libexpat1-dev_2.10.0-1+pamolive5_amd64.deb",
}
# Independently compared laboratory package bytes (run 48198204628). These
# pins are external to SOURCE-REBUILD/3 self-asserted DATA.
REVIEWED_PACKAGE_PINS = {
    "libexpat1": (131972, "12cc153f2bc8430bccfb0d5228e7336e18582826d2de069cae61852cccc70be1"),
    "libexpat1-dev": (190208, "e110d2f9c944968cb8dfd9983b49e4ef7767980828ed59ff1da99f9b54cc7d6e"),
}
# First-build receipt/ELF bytes (run 48197086244); exact-image CI remains required.
REVIEWED_REBUILD_SHA256 = "76a5e101a2d41824299d6ea01963ed0c1aa1c2bf1acd846daeaa52bf60c5e2f9"
REVIEWED_ACTIVE_ELF = {
    "_elementtree": "08986d651312fef49e9c2450193d7ceecb43b65605ce880c96051953cc0a6629",
    "libexpat.so.1": "dcd0cea4b6f18f2fada203054965e7dfcc3cf0dc705c51dc9adea35023ea288d",
    "libexpatw.so.1": "0b5ad7df93d4a22a354e92da55dc07fe7ded81c3f91c431bc8bbb80e969660d9",
    "pyexpat": "4e9d0af8b9b0af4bb998f0bff493d608adebe11f534fc5d771e860cf1b2f9e92",
}
REVIEWED_OLD_ELF = {
    "36e7e50d21edcabed383bfddc594bb261c1c7cce456afdf23c5f53e849cda67c",
    "47441b4b394664b6efd5b4ad6780a627962d4f105fcc8407929175fce0c0b013",
    "5c099081b395cf25acfca1feda283c6730dc3647a70f3221f4d95b48fffe0219",
    "c57ac6e6d574898e3b38e82217264b7a5da9531fd0b98fb82577a9f69512accf",
}
BASE_ENV = [
    "PATH=/usr/local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "LANG=C.UTF-8",
    "GPG_KEY=7169605F62C751356D054A26A821E680E5FA6305",
    "PYTHON_VERSION=3.12.16",
    "PYTHON_SHA256=b5796915dc45ff745cfb4e990a7e7c93d6f546328a102ce31448d69ebc37575c",
]
RUNTIME_ENV = BASE_ENV + [
    "LD_LIBRARY_PATH=/opt/pamolive-freerdp/lib:/opt/pamolive-guac/lib",
    "PYTHONDONTWRITEBYTECODE=1",
    "PYTHONUNBUFFERED=1",
    "PSYCOPG_IMPL=c",
]


def check_config(config):
    value = config["config"]
    gate.require(
        value["Env"] == RUNTIME_ENV
        and value.get("User") == "root"
        and value.get("WorkingDir") == "/app"
        and value.get("Cmd") == ["python", "deploy/runtime.py"]
        and value.get("Entrypoint") is None
        and value.get("ExposedPorts") == {"8000/tcp": {}},
        "expat_runtime_config",
    )
    health = value["Healthcheck"]
    gate.require(
        health["Test"]
        == [
            "CMD-SHELL",
            'python -c "import urllib.request; '
            "urllib.request.urlopen('http://localhost:8000/health/', timeout=4)\"",
        ]
        and health["Interval"] == 20_000_000_000
        and health["Timeout"] == 5_000_000_000
        and health["StartPeriod"] == 20_000_000_000,
        "expat_healthcheck",
    )


def check_package(raw):
    matches = []
    for paragraph in raw.decode("utf8").split("\n\n"):
        if "Package: libexpat1" not in paragraph.splitlines():
            continue
        fields = {}
        for line in paragraph.splitlines():
            if line.startswith((" ", "\t")):
                continue
            name, separator, value = line.partition(": ")
            gate.require(separator and name not in fields, "expat_dpkg_field")
            fields[name] = value
        matches.append(fields)
    gate.require(
        len(matches) == 1
        and matches[0].get("Version") == "2.10.0-1+pamolive5"
        and matches[0].get("Status") == "install ok installed"
        and matches[0].get("Architecture") == "amd64",
        "expat_dpkg_identity",
    )


LOCAL_BACKPORT_PROOF = {
    "schema": "pamolive.expat-local-backports/1",
    "policy": "expat-2.10.0-local-two-advisory-v1",
    "local_package_version": "2.10.0-1+pamolive2",
    "patches": {
        "CVE-2026-124317.patch": "453f41710ea2394887a8fa5f4b3121ebce36ffb5eadcc4404de2e0dbdf204d1a",
        "CVE-2026-128241.patch": "78203c87cb0d854e3a7a6d36840e90c9370070cb2e49e36cb4ce5e01c8a974f1",
    },
    "files": {
        "expat/lib/xmltok.c": {
            "base_sha256": "44baab2a4970749f6f29992bbbc1b3c62239ef9ec2a20de96332ef4659b9e32d",
            "post_sha256": "07dda873d9d75643f9e4a1b83878ba0230f7782966375449928387c85a62caf8",
        },
        "expat/tests/misc_tests.c": {
            "base_sha256": "a2e4bd074fbd83a87ab298e79a13599e5a4afe65f542d6026a314b98a4ddfd9b",
            "post_sha256": "828923bf773317386dff577ccf26c0e2b04d3b6762fdd633bbe6324214a13dcf",
        },
        "expat/xmlwf/xmltchar.h": {
            "base_sha256": "3ca28b7ff0f149de1e022ce4031aed1092a8981cc86e62e45131fa1b04964755",
            "post_sha256": "c92e56aec7e5803b2213e9bcd276515b554041d6474ecabaa7def8a4876d29d5",
        },
        "expat/xmlwf/xmlwf.c": {
            "base_sha256": "12b11917c336ab01e580c17f02018986838482a51f7c61708a50e55cc5e83afc",
            "post_sha256": "94d0aeeb889b06f9cb6e3865427510804216797a5ece71fe60653976e7bc5c37",
        },
    },
    "base_authentication_required_before_extraction": True,
    "upstream_signature_covers_local_changes": False,
    "fixed4_admitted": False,
    "new_advisories_admitted": False,
    "product_qualified": False,
    "operational_go": False,
}
NEW_ADVISORY_PROOF = {
    "schema": "pamolive.expat-three-advisory-local-backports/1",
    "local_package_version": "2.10.0-1+pamolive3",
    "release_sha256": "5466a341f9c692ef7a958a6881311be597f8e1ce345984cf78414f54793dea4c",
    "upstream": (
        {"pr": 1537, "merge_commit": "ae1ada35c87169f48202ac37b007c27c92cc5a61",
         "diff_sha256": "9391b67e603ec4e67f082b7cc3ffac93c42ab583f8df7ba51c992f720012e4c3"},
        {"pr": 1535, "merge_commit": "d6febd894fd9e1df62af203d16bd478f7e7e50b4",
         "diff_sha256": "dfca54c32148a0d6d42f9addd8a69734c2cce3450ab7f4caba21717277264ab2"},
        {"pr": 1545, "merge_commit": "c878885fe8fbee8b63ab2d7068be70c83cd7f1b4",
         "diff_sha256": "bb8ed7773937b38537c43bd170d1c435be98319cccefe1ea000429511bb3b15e"},
    ),
    "local_patches": {
        "CVE-2026-137992.patch": "9cd6b667103b698b540f58c4fc06ecbc2f47c8e66060bd3793eeeebc3fc0dd85",
        "CVE-2026-141595.patch": "79f199e93e452c0a0f1b550aa4d1d1d79085814258164dc3001c8ec4a11f7412",
        "CVE-2026-141596.patch": "fb290adc9d38fa50458d5d7b6d15cc499c92d7027bd85d667943dd42ca6c998e",
    },
    "source_files": {
        "expat/lib/xmlparse.c": {
            "pre_sha256": "9443794afe78dfab5cccf27e803b30359a55dbf9eaadbd54297522b72356833c",
            "post_sha256": "e39c623fccd8f7a1d39930d2c2ba1cbc849382d9c461622ae294884408574366",
        },
        "expat/lib/entities.h": {
            "pre_sha256": "ed3546fec0e33f14a99c95753357becfaec7c577965dc442d1cefd437acc5e92",
            "post_sha256": "a932c25aeec55bb2d3a0e714739d89380c0c0f2b3452063466ad51441d89c4e1",
        },
        "expat/tests/basic_tests.c": {
            "pre_sha256": "441a7e5b3919758896b4f46396b0cac774dc109693b5108a07eb122060fa72ca",
            "post_sha256": "2ce9634b8982ca5ade33146669c1370fff8bc145f6d19c9fd50e1713b431377a",
        },
        "expat/tests/misc_tests.c": {
            "pre_sha256": "828923bf773317386dff577ccf26c0e2b04d3b6762fdd633bbe6324214a13dcf",
            "post_sha256": "ddef6dbfaff091f3f5974b41163c1ad61a303bf938e088926f32bc94c235e651",
        },
    },
    "old_local_patches_preserved": True,
    "source_only_receipt": True,
    "upstream_signature_covers_local_rebase": False,
    "signature_reverified_here": False,
    "binary_built": False,
    "advisories_admitted": False,
    "product_qualified": False,
}
UTF16_BOUNDARY_PROOF = {
    "schema": "pamolive.expat-utf16-boundary-backport/1",
    "local_package_version": "2.10.0-1+pamolive4",
    "release_sha256": "5466a341f9c692ef7a958a6881311be597f8e1ce345984cf78414f54793dea4c",
    "upstream_pr": 1519,
    "local_patch_sha256": "3ec4bf04436fa2b34a6540e525ebdc79f6f2991cb22242ccb5257793b2281f8c",
    "pre_sha256": "07dda873d9d75643f9e4a1b83878ba0230f7782966375449928387c85a62caf8",
    "post_sha256": "6642b5786a8c168f32ab428dd1b81f15e5251598ece1d338af16e0374e73f100",
    "old_local_patches_preserved": True,
    "source_only_receipt": True,
    "upstream_signature_covers_local_rebase": False,
    "binary_built": False,
    "advisory_admitted": False,
    "product_qualified": False,
}
SHORT_READ_PROOF = {
    "schema": "pamolive.expat-short-read-backport/1",
    "local_package_version": "2.10.0-1+pamolive5",
    "upstream_pr": 1542,
    "upstream_merge_commit": "506dc1424afcfea4837f3b402aa9de0ce44e08b4",
    "local_patch_sha256": "6c07f77157f69a434d3c80aefb5260343caa9627cd5f9dfd2087124b0b200618",
    "pre_sha256": "4d2a204c94285b0c459397619acfca5a8f5d690fbd8f419ac45879074e6afebd",
    "post_sha256": "09c5165725280b1e286527701a16406e493855406f41e957b201c5c906564500",
    "source_only_receipt": True,
    "upstream_signature_covers_local_rebase": False,
    "binary_built": False,
    "advisory_admitted": False,
    "product_qualified": False,
}
SOURCE_AUDIT_HASHES = {
    "lib/xmlparse.c": "9443794afe78dfab5cccf27e803b30359a55dbf9eaadbd54297522b72356833c",
    "Changes": "b200119004e21b89102f35b551bcdd26a479d0b882c98435e6b53e08ca75dd39",
    "tests/acc_tests.c": "b14268ec3f20b830742b66ee0144dd9264f70de5371de651ab34346f24a80c1b",
    "tests/alloc_tests.c": "0ae93e47a57c670beec81b899108a2691f0a46af74a389762c41aff53ddfa8b9",
}
PYTHON_CASES = [
    "utf8", "latin1", "charrefs", "quadratic", "attributes", "entities", "external",
    "capsule-first", "capsule-last",
]


def check_source_rebuild(value):
    # Receipt DATA, never crypto/Root admission. Exact current policy; no V1 fallback.
    gate.require(
        type(value) is dict and value.get("schema") == "pamolive.expat-source-rebuild/4",
        "expat_local_rebuild_schema",
    )
    gate.require(
        json.dumps(value.get("local_backports"), sort_keys=True)
        == json.dumps(LOCAL_BACKPORT_PROOF, sort_keys=True),
        "expat_local_backport_proof",
    )
    gate.require(
        gate.canonical(value.get("new_advisory_backports"))
        == gate.canonical(NEW_ADVISORY_PROOF),
        "expat_new_advisory_backport_proof",
    )
    gate.require(
        gate.canonical(value.get("utf16_boundary_backport"))
        == gate.canonical(UTF16_BOUNDARY_PROOF),
        "expat_utf16_boundary_backport_proof",
    )
    gate.require(
        gate.canonical(value.get("short_read_backport"))
        == gate.canonical(SHORT_READ_PROOF),
        "expat_short_read_backport_proof",
    )
    rows = value.get("packages")
    gate.require(
        type(rows) is list
        and len(rows) == 2
        and {r.get("package") for r in rows} == {"libexpat1", "libexpat1-dev"}
        and all(r.get("version") == "2.10.0-1+pamolive5" for r in rows),
        "expat_local_rebuild_packages",
    )
    gate.require(value.get("fixed4_admitted") is False, "expat_local_rebuild_authority")
    gate.require(value.get("new_advisories_admitted") is False,
                 "expat_new_advisory_rebuild_authority")


def check_embedded_packages(facts, source_rebuild, *, reviewed_rebuild):
    """Bind product-graph package bodies to the image and, when reviewed, lab pins."""
    expected_paths = set(PACKAGE_FILES.values())
    actual_paths = {
        path for path, node in facts.final_nodes.items()
        if path.startswith(PREFIX + "packages/") and node.get("type") != "directory"
    }
    gate.require(actual_paths == expected_paths, "expat_package_namespace")
    source_rows = {row["package"]: row for row in source_rebuild["packages"]}
    report = {}
    for package, path in PACKAGE_FILES.items():
        node = facts.final_nodes.get(path, {})
        raw = facts.captured.get(path)
        gate.require(
            node.get("type") == "file" and path not in facts.ambiguous_nodes
            and type(raw) is bytes and 0 < len(raw) <= 1024**2,
            "expat_package_file",
        )
        size, digest = len(raw), hashlib.sha256(raw).hexdigest()
        declared = source_rows[package]
        gate.require(
            declared.get("bytes") == size and declared.get("sha256") == digest,
            "expat_package_declared_bytes",
        )
        if reviewed_rebuild:
            gate.require(
                (size, digest) == REVIEWED_PACKAGE_PINS[package],
                "expat_reviewed_package_bytes",
            )
        report[package] = {"path": path, "bytes": size, "sha256": digest}
    return report


def check_embedded_receipts(source_audit, sanitizer, qualification, source_rebuild, runtime):
    """Validate bounded DATA receipts, not source-to-binary or CVE admission."""
    gate.require(gate.canonical(source_audit) == gate.canonical({
        "local_backports": LOCAL_BACKPORT_PROOF,
        "new_advisory_backports": NEW_ADVISORY_PROOF,
        "utf16_boundary_backport": UTF16_BOUNDARY_PROOF,
        "short_read_backport": SHORT_READ_PROOF,
        "equal_source_hashes": SOURCE_AUDIT_HASHES,
        "overflow_checks": "source only; no huge trigger executed",
        "crypto_or_runtime_proved": False,
    }), "expat_source_audit_receipt")
    gate.require(gate.canonical(sanitizer) == gate.canonical({
        "schema": "pamolive.expat-sanitizer/4",
        "local_backports": LOCAL_BACKPORT_PROOF,
        "new_advisory_backports": NEW_ADVISORY_PROOF,
        "utf16_boundary_backport": UTF16_BOUNDARY_PROOF,
        "short_read_backport": SHORT_READ_PROOF,
        "test_only_source_delta": "two actual-local size_t static assertions",
        "UBSan": True,
        "full_huge_attribute_trigger_executed": False,
        "installed_in_runtime": False,
        "fixed4_admitted": False,
        "new_advisories_admitted": False,
    }), "expat_sanitizer_receipt")
    gate.require(gate.canonical(qualification) == gate.canonical({
        "native_fixture": True,
        "wide_exported_C_regression": True,
        "wide_CXX_exported_ABI_smoke": True,
        "full_CXX_suite_claimed": False,
        "python_cases": PYTHON_CASES,
        "cpython_stdlib": ["test_pyexpat", "test_xml_etree", "test_xml_etree_c"],
        "fixed4_admitted": False,
        "remaining": [
            "full upstream narrow/wide logs",
            "ABI comparison",
            "UBSan source build on bounded attribute corpus",
            "exact-image inventory/new scan and consumers",
        ],
    }), "expat_qualification_receipt")
    gate.require(runtime.get("cases") == PYTHON_CASES and
                 source_rebuild.get("local_backports") == source_audit["local_backports"] ==
                 sanitizer["local_backports"] and
                 source_rebuild.get("new_advisory_backports") ==
                 source_audit["new_advisory_backports"] ==
                 sanitizer["new_advisory_backports"] and
                 source_rebuild.get("utf16_boundary_backport") ==
                 source_audit["utf16_boundary_backport"] ==
                 sanitizer["utf16_boundary_backport"] and
                 source_rebuild.get("short_read_backport") ==
                 source_audit["short_read_backport"] ==
                 sanitizer["short_read_backport"] and
                 source_rebuild.get("tests") == ["build/check", "buildw/tests/check"] and
                 source_rebuild.get("full_CXX_suite_claimed") is False and
                 source_rebuild.get("local_build_attestation") is False,
                 "expat_receipt_lineage")


def identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size, info.st_mtime_ns)


def check_reviewed_rebuild(active, source_rebuild, status):
    from deploy.krb5_official import status_paragraphs

    gate.require(
        hashlib.sha256(gate.canonical(source_rebuild).encode()).hexdigest()
        == REVIEWED_REBUILD_SHA256,
        "expat_reviewed_rebuild",
    )
    gate.require(
        {name: row["sha256"] for name, row in active.items()} == REVIEWED_ACTIVE_ELF,
        "expat_reviewed_ELF",
    )
    for name, row in active.items():
        target = MODULES.get(name, "/usr/lib/x86_64-linux-gnu/" + name + ".13.1")
        gate.require(row["target"] == target, "expat_reviewed_target")
    expat_packages = []
    for row in status_paragraphs(status):
        name = row["Package"]
        package_source = row.get("Source", name).partition(" ")[0]
        if row["Status"].endswith(" installed") and (
            package_source == "expat" or name in {"expat", "libexpat1", "libexpat1-dev"}
        ):
            expat_packages.append(row)
    gate.require(
        len(expat_packages) == 1
        and expat_packages[0]["Package"] == "libexpat1"
        and expat_packages[0].get("Source") in ("expat", "expat (2.10.0-1+pamolive5)"),
        "expat_reviewed_dpkg_source",
    )


def examine(archive, expected_image_id, *, reviewed_rebuild=False):
    gate.require(bool(re.fullmatch(r"sha256:[0-9a-f]{64}", expected_image_id)), "expat_image_id")
    path = Path(archive)
    before = path.lstat()
    gate.require(
        stat.S_ISREG(before.st_mode) and 0 < before.st_size <= image.MAX_ARCHIVE_SIZE,
        "expat_archive_regular_budget",
    )
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        gate.require(identity(opened) == identity(before), "expat_archive_changed")
        archive_sha = image.archive_hash(None, archive_stream=stream)
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode="r:", tarinfo=gate.BoundedTarInfo) as outer:
            manifest = gate.docker_manifest(outer, require_config=True)
            config_raw = image.tar_metadata(outer, manifest["Config"], 2 * 1024**2)
        gate.require(
            "sha256:" + hashlib.sha256(config_raw).hexdigest() == expected_image_id,
            "expat_configuration_changed",
        )
        check_config(gate.json_bytes(config_raw))
        stream.seek(0)
        facts = gate.archive_facts(
            None, [{"kind": "elf_set"}],
            read_paths=PATHS + list(PACKAGE_FILES.values()), archive_stream=stream
        )
        gate.require(all(name in facts.captured for name in PATHS), "expat_receipt_missing")
        data = {name: gate.json_bytes(facts.captured[name]) for name in PATHS[:-1]}
        for name in PATHS[6:9]:
            expected = (json.dumps(data[name], sort_keys=True, indent=2) + "\n").encode()
            gate.require(facts.captured[name] == expected, "expat_receipt_encoding")
        check_package(facts.captured[PATHS[-1]])
        old, active = data[PATHS[0]], data[PATHS[1]]
        gate.require(set(old) == set(active) == KEYS, "expat_ABI_closure")
        forbidden = set()
        for key in KEYS:
            gate.require(gate.SHA.fullmatch(old[key]["sha256"]), "expat_old_hash")
            forbidden.add(old[key]["sha256"])
        gate.require(len(forbidden) == 4, "expat_old_hash_count")
        if reviewed_rebuild:
            gate.require(forbidden == REVIEWED_OLD_ELF, "expat_reviewed_old_ELF")
        stream.seek(0)
        gate.archive_facts(
            None, [{"kind": "elf_set"}], archive_stream=stream, forbidden_elf_sha256=forbidden
        )
        allowed = set()
        for key, row in active.items():
            expected = MODULES.get(key, "/usr/lib/x86_64-linux-gnu/" + key)
            gate.require(
                row["alias"] == expected and row["sha256"] != old[key]["sha256"],
                "expat_active_identity",
            )
            target = row["target"]
            gate.require(
                PurePosixPath(target).parent == PurePosixPath(expected).parent,
                "expat_active_target",
            )
            gate.require(
                facts[1].get(target) == {"sha256": row["sha256"], "class": 64}, "expat_active_bytes"
            )
            gate.require(facts.entries[target].get("machine") == 62, "expat_active_machine")
            gate.require(row["rpath"] == [] and row["runpath"] == [], "expat_search_override")
            needed = {"libc.so.6", "libexpat.so.1"} if key == "pyexpat" else {"libc.so.6"}
            gate.require(
                type(row["needed"]) is list
                and len(row["needed"]) == len(needed)
                and set(row["needed"]) == needed,
                "expat_dynamic_dependencies",
            )
            if target != expected:
                alias = facts.entries.get(expected, {})
                gate.require(
                    alias.get("type") == "symlink"
                    and alias.get("target") in (target, PurePosixPath(target).name),
                    "expat_provider_alias",
                )
            if key not in MODULES:
                gate.require(row["soname"] == key, "expat_soname")
                allowed.update((expected, target))
        for name in facts[0]:
            if re.fullmatch(r"libexpatw?\.so(?:\..+)?", PurePosixPath(name).name):
                gate.require(name in allowed, "expat_other_physical_provider")
        runtime = data[PATHS[5]]
        gate.require(
            runtime.get("schema") == "pamolive.expat-runtime/2"
            and runtime["package_version"] == "2.10.0-1+pamolive5"
            and runtime["fixed4_admitted"] is False,
            "expat_runtime_receipt",
        )
        check_source_rebuild(data[PATHS[3]])
        packages = check_embedded_packages(
            facts, data[PATHS[3]], reviewed_rebuild=reviewed_rebuild
        )
        check_embedded_receipts(
            data[PATHS[6]], data[PATHS[7]], data[PATHS[8]], data[PATHS[3]], runtime
        )
        if reviewed_rebuild:
            check_reviewed_rebuild(active, data[PATHS[3]], facts.captured[PATHS[-1]])
        snapshot = data[PATHS[4]]
        gate.require(
            snapshot["metadata_equal"] is True and snapshot["base_origin_attested"] is False,
            "expat_snapshot_receipt",
        )
        build = data[PATHS[2]]
        gate.require(
            build["optimization"]["policy"] == "xml-local-no-pgo-v1", "expat_optimization_policy"
        )
        payload_binding = deb_payload.bind(
            facts.captured[PACKAGE_FILES["libexpat1"]],
            facts.captured[PACKAGE_FILES["libexpat1-dev"]],
            active,
            build,
        )
        # Same FD/buffer identity through all passes; never a late pathname hash.
        gate.require(
            image.archive_hash(None, archive_stream=stream) == archive_sha, "expat_archive_changed"
        )
        after_fd, after_path = os.fstat(stream.fileno()), path.lstat()
        gate.require(
            identity(after_fd) == identity(before)
            and identity(after_path) == identity(before)
            and after_fd.st_ctime_ns == opened.st_ctime_ns
            and after_path.st_ctime_ns == before.st_ctime_ns,
            "expat_archive_changed",
        )
    return {
        "schema": "pamolive.expat-product-image/3",
        "image_id": expected_image_id,
        "archive_sha256": archive_sha,
        "active": active,
        "old_ELF_hashes_absent_all_layers": sorted(forbidden),
        "source_rebuild": data[PATHS[3]],
        "embedded_packages": packages,
        "payload_binding": payload_binding,
        "python_build": build,
        "snapshot": snapshot,
        "runtime": runtime,
        "embedded_receipts_sha256": {
            name.removeprefix(PREFIX): hashlib.sha256(facts.captured[name]).hexdigest()
            for name in PATHS[6:9]
        },
        "native_report_metadata_attested": False,
        "fixed4_admitted": False,
        "product_qualified": False,
        "operational_GO": False,
    }


def report_bytes(report):
    return (json.dumps(report, sort_keys=True) + "\n").encode("utf-8")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--archive", required=True)
    parser.add_argument("--image-id", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args(argv)
    value = examine(args.archive, args.image_id)
    with Path(args.output).open("xb") as stream:
        stream.write(report_bytes(value))


if __name__ == "__main__":
    main()
