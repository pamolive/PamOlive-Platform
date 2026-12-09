"""Pinned CVE-2026-134703 source backport on authenticated Expat 2.10.0."""

from pathlib import Path

import source_audit
from common import HERE, check_materials, material, need, read, record, sha

SCHEMA = "pamolive.expat-utf16-boundary-backport/1"
LOCAL_VERSION = "2.10.0-1+pamolive4"
RELEASE_SHA256 = "5466a341f9c692ef7a958a6881311be597f8e1ce345984cf78414f54793dea4c"
PATCH = "CVE-2026-134703.patch"
PATCH_SHA256 = "3ec4bf04436fa2b34a6540e525ebdc79f6f2991cb22242ccb5257793b2281f8c"
SOURCE = "expat/lib/xmltok.c"
PRE_SHA256 = "07dda873d9d75643f9e4a1b83878ba0230f7782966375449928387c85a62caf8"
POST_SHA256 = "6642b5786a8c168f32ab428dd1b81f15e5251598ece1d338af16e0374e73f100"
UPSTREAM_PR = 1519

STEP = ({
    "name": PATCH,
    "sha256": PATCH_SHA256,
    "files": {SOURCE: {"pre_sha256": PRE_SHA256, "post_sha256": POST_SHA256}},
},)


def pinned_input(materials):
    """Recreate the exact preimage after the two older source backports."""
    check_materials(materials)
    release = material(materials, "expat-2.10.0.tar.gz")
    need(sha(release) == RELEASE_SHA256, "utf16_release_sha256")
    originals = {
        name: source_audit.member(release, "expat-2.10.0/" + name.removeprefix("expat/"))
        for name in source_audit.FILE_PINS
    }
    prior = source_audit.transform(originals, source_audit.capture_patches())
    need(sha(prior[SOURCE]) == PRE_SHA256, "utf16_source_preimage")
    return prior[SOURCE]


def transform(source, patch):
    need(type(source) is bytes and sha(source) == PRE_SHA256, "utf16_source_preimage")
    result = source_audit.transform_pinned_sequence(
        {SOURCE: source}, {PATCH: patch}, STEP
    )[SOURCE]
    need(sha(result) == POST_SHA256, "utf16_source_postimage")
    return result


def proof():
    return {
        "schema": SCHEMA,
        "local_package_version": LOCAL_VERSION,
        "release_sha256": RELEASE_SHA256,
        "upstream_pr": UPSTREAM_PR,
        "local_patch_sha256": PATCH_SHA256,
        "pre_sha256": PRE_SHA256,
        "post_sha256": POST_SHA256,
        "old_local_patches_preserved": True,
        "source_only_receipt": True,
        "upstream_signature_covers_local_rebase": False,
        "binary_built": False,
        "advisory_admitted": False,
        "product_qualified": False,
    }


def apply_backport(root, receipt, *, debian):
    target = Path(root) / (SOURCE if debian else SOURCE.removeprefix("expat/"))
    before = read(target, 1024**2)
    after = transform(before, read(HERE / PATCH, 16384))
    need(read(target, 1024**2) == before, "utf16_source_changed")
    need(target.write_bytes(after) == len(after), "utf16_short_write")
    need(read(target, 1024**2) == after, "utf16_write_postimage")
    value = proof()
    record(receipt, value)
    return value
