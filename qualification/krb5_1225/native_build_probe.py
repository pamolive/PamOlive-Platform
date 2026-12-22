"""Build a non-admitted Kerberos 1.22.5 Debian candidate in an isolated container.

The caller verifies the detached signature before invoking this offline stage.
Only a DATA candidate and build evidence are produced; product use is separate.
"""

import importlib
import re
import sys
from pathlib import Path

from qualification.krb5_1225 import packaging_probe as packaging
from qualification.krb5_1225 import source_review as source

VERSION = "1.22.5-0+pamolive1"
SOURCE_ROOT = "krb5-1.22.5/"


def patched_materials():
    model = importlib.import_module("source_model")
    receipt = packaging.probe()
    if receipt["product_admitted"] or receipt["all_omitted_patch_semantics_reviewed"]:
        raise ValueError("unexpected_admission")
    plan = source.json_value(source.pinned(source.PLAN))
    upstream = source.archive_buffers(source.pinned(source.NEW), "gz")
    package = source.archive_buffers(packaging.pinned_packaging(), "xz")
    if not all(name.startswith(SOURCE_ROOT) for name in upstream) or not all(
        name.startswith("debian/") for name in package
    ):
        raise ValueError("archive_root")
    tree = {name.removeprefix(SOURCE_ROOT): row[0] for name, row in upstream.items()}
    fresh_patches = {}
    touched = set()
    for row in plan["series"]:
        if row["action"] not in packaging.APPLIED_ACTIONS:
            continue
        old_patch = source.read(source.PATCHES / row["rebased"], 128 * 1024)
        after = packaging.apply_row(tree, row, old_patch)
        fresh = model.rebased_patch(tree, after)
        if (
            source.transform(tree, fresh) != after
            or model.transform(after, fresh, reverse=True) != tree
        ):
            raise ValueError("new_patch_roundtrip")
        fresh_patches[row["rebased"]] = fresh
        touched.update(path["name"] for path in model.patch_files(fresh))
        tree = after
    compatibility = plan["test_compatibility"]
    old_patch = source.read(source.PATCHES / compatibility["name"], 128 * 1024)
    if source.sha(old_patch) != compatibility["sha256"]:
        raise ValueError("compatibility_patch_pin")
    after = source.transform(tree, old_patch)
    fresh = model.rebased_patch(tree, after)
    if (
        source.transform(tree, fresh) != after
        or model.transform(after, fresh, reverse=True) != tree
    ):
        raise ValueError("compatibility_roundtrip")
    fresh_patches[compatibility["name"]] = fresh
    touched.update(path["name"] for path in model.patch_files(fresh))
    tree = after
    if len(fresh_patches) != 11 or len(touched) < 20:
        raise ValueError("patch_inventory")
    package = importlib.import_module("build_upgrade").packaging_symbols(package)
    series = ("\n".join(fresh_patches) + "\n").encode()
    package["debian/patches/series"] = (series, 0o644)
    for name, raw in fresh_patches.items():
        package["debian/patches/" + name] = (raw, 0o644)
    changelog = (
        f"krb5 ({VERSION}) trixie; urgency=high\n\n"
        "  * Non-admitted MIT 1.22.5 candidate for isolated qualification.\n\n"
        " -- PamOlive Qualification <qualification@pamolive.invalid>  "
        "Tue, 22 Dec 2026 00:00:00 +0000\n\n"
    ).encode()
    previous, mode = package["debian/changelog"]
    if mode != 0o644 or not previous.startswith(b"krb5 ("):
        raise ValueError("changelog_preimage")
    package["debian/changelog"] = (changelog + previous, 0o644)
    final_hashes = {path: source.sha(tree[path]) for path in sorted(touched)}
    return upstream, package, fresh_patches, final_hashes


def write_tree(root, files, prefix=""):
    common = importlib.import_module("common")
    for name, (raw, mode) in files.items():
        if not name.startswith(prefix):
            raise ValueError("write_root")
        target = root / name.removeprefix(prefix)
        target.parent.mkdir(parents=True, exist_ok=True)
        common.write_new(target, raw, mode)


def prepare(output):
    upstream, package, patches, final_hashes = patched_materials()
    output = Path(output)
    output.mkdir(mode=0o700)
    source_dir = output / "krb5-1.22.5"
    source_dir.mkdir(mode=0o700)
    write_tree(source_dir, upstream, SOURCE_ROOT)
    write_tree(source_dir, package)
    receipt = {
        "schema": "pamolive.krb5-1.22.5-native-build-DATA.v1",
        "source_sha256": source.PINS[source.NEW][1],
        "packaging_sha256": packaging.PACKAGING_SHA256,
        "version": VERSION,
        "patches": [{"name": name, "sha256": source.sha(raw)} for name, raw in patches.items()],
        "expected_patched_files": final_hashes,
        "omitted_patch_semantics_reviewed": False,
        "native_build_verified": False,
        "abi_admitted": False,
        "product_admitted": False,
    }
    importlib.import_module("common").record(output / "prepared.json", receipt)
    return source_dir, receipt


def build(output):
    output = Path(output)
    source_dir, receipt = prepare(output)
    common = importlib.import_module("common")
    old_build = importlib.import_module("build_upgrade")
    environment = old_build.BUILD_ENV
    for index, row in enumerate(receipt["patches"], 1):
        log = output / f"quilt-{index:02d}"
        stdout = common.command(
            ["/usr/bin/quilt", "--quiltrc", "/dev/null", "push"],
            source_dir,
            log,
            seconds=30,
            env=environment,
        )
        stderr = common.read(log / "stderr", 2 * 1024**2)
        if re.search(rb"\b(?:fuzz|offset)\b", stdout + stderr, re.I):
            raise ValueError("patch_not_fuzz_zero")
    for path, digest in receipt["expected_patched_files"].items():
        if source.sha(common.read(source_dir / path, 16 * 1024**2)) != digest:
            raise ValueError("applied_source_bytes")
    old_build.dpkg_build(source_dir, output / "dpkg-buildpackage")
    package_files = sorted(output.glob("*.deb"))
    expected_names = {
        f"{name}_{VERSION}_amd64.deb" for name in (*old_build.RUNTIME, *old_build.SDK)
    }
    if not expected_names <= {path.name for path in package_files}:
        raise ValueError("required_binary_packages_missing")
    packages = []
    for path in package_files:
        if path.name in expected_names:
            raw = common.read(path, 64 * 1024**2)
            packages.append({"name": path.name, "bytes": len(raw), "sha256": source.sha(raw)})
    common.record(
        output / "build-result.json",
        {
            "schema": "pamolive.krb5-1.22.5-native-build-result-DATA.v1",
            "version": VERSION,
            "packages": packages,
            "native_build_verified": True,
            "abi_admitted": False,
            "product_admitted": False,
        },
    )
    abi = importlib.import_module("abi_data")
    baseline = abi.capture(Path("/"))
    common.record(output / "ABI-build-container-before.json", baseline)
    candidate_root = output / "candidate-root"
    candidate_root.mkdir(mode=0o700)
    for package in old_build.RUNTIME:
        filename = f"{package}_{VERSION}_amd64.deb"
        common.command(
            ["/usr/bin/dpkg-deb", "--extract", str(output / filename), str(candidate_root)],
            output,
            output / f"extract-{package}",
            seconds=30,
        )
    candidate = abi.capture(candidate_root)
    common.record(output / "ABI-candidate.json", candidate)
    try:
        compared = abi.compare(baseline, candidate)
    except ValueError as exc:
        common.record(
            output / "ABI-comparison-refusal.json",
            {
                "schema": "pamolive.krb5-1.22.5-ABI-refusal-DATA.v1",
                "code": str(exc),
                "baseline_is_product_image": False,
                "abi_admitted": False,
                "product_admitted": False,
            },
        )
        raise
    compared["baseline_is_product_image"] = False
    common.record(output / "ABI-comparison-DATA.json", compared)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: native_build_probe.py OUTPUT_DIRECTORY")
    build(sys.argv[1])
