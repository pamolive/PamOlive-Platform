"""Measure the Debian packaging rebase on pinned MIT 1.22.5 source bytes.

This is a bounded in-memory DATA probe. It does not build, install or admit a
library; omitted security patches still require a human semantic review.
"""

import json

from qualification.krb5_1225 import source_review as source

PACKAGING = source.ROOT / "deploy/krb5-remediation/materials/krb5_1.22.1-3.debian.tar.xz"
PACKAGING_SIZE = 111476
PACKAGING_SHA256 = "519ad7537260ebc450a678b38f00c8deaf0e05d848d0e5cfeef1ddb154663ba8"
EXPECTED_CHANGED_PREIMAGES = {
    ("debian-local/0001-Debian-HURD-compatibility.patch", "src/include/k5-int.h"),
    ("0011-Allow-kpropd-to-bind-even-if-only-loopback-is-config.patch", "src/kprop/kpropd.c"),
    ("0014-Improve-future-OpenSSL-compatibility.patch", "src/plugins/tls/k5tls/openssl.c"),
    (
        "0015-Use-X509_check_host-to-verify-KKDCP-server-cert.patch",
        "src/plugins/tls/k5tls/openssl.c",
    ),
    (
        "0016-PATCH-Prevent-read-overrun-in-libkdb_lda.patch",
        "src/plugins/kdb/ldap/libkdb_ldap/ldap_principal2.c",
    ),
}
APPLIED_ACTIONS = {"apply", "rebase_exact_source"}
OMITTED_ACTIONS = {
    "already_upstream",
    "already_upstream_with_later_context_changes",
    "omit_development_ignore_file",
    "omit_preserve_current_strict_hostname_policy",
}


def pinned_packaging():
    raw = source.read(PACKAGING, PACKAGING_SIZE)
    if len(raw) != PACKAGING_SIZE or source.sha(raw) != PACKAGING_SHA256:
        raise ValueError("packaging_pin")
    return raw


def apply_row(tree, row, patch_bytes):
    if source.sha(patch_bytes) != row["rebased_sha256"]:
        raise ValueError("rebased_patch_pin")
    return source.transform(tree, patch_bytes)


def probe():
    source.review()
    plan = source.json_value(source.pinned(source.PLAN))
    package = source.archive_buffers(pinned_packaging(), "xz")
    if not all(name.startswith("debian/") for name in package):
        raise ValueError("packaging_root")
    series = package["debian/patches/series"][0]
    if source.sha(series) != plan["series_sha256"] or series.decode().splitlines() != [
        row["name"] for row in plan["series"]
    ]:
        raise ValueError("packaging_series")
    tree = source.source_tree(source.pinned(source.NEW), "krb5-1.22.5/")
    changed = set()
    measured = []
    for row in plan["series"]:
        name, action = row["name"], row["action"]
        original = package["debian/patches/" + name][0]
        if source.sha(original) != row["original_sha256"]:
            raise ValueError("original_patch_pin")
        before = {path: source.sha(tree[path]) for path in row.get("before", {})}
        changed.update(
            (name, path) for path, digest in before.items() if digest != row["before"][path]
        )
        if action in APPLIED_ACTIONS:
            patch_bytes = source.read(source.PATCHES / row["rebased"], 128 * 1024)
            tree = apply_row(tree, row, patch_bytes)
        elif action not in OMITTED_ACTIONS:
            raise ValueError("unreviewed_patch_action")
        after = {path: source.sha(tree[path]) for path in row.get("after", {})}
        measured.append(
            {
                "name": name,
                "action_in_previous_plan": action,
                "before_1225": before,
                "after_1225": after,
                "semantic_reinspection_required": action in OMITTED_ACTIONS
                and any((name, path) in changed for path in before),
            }
        )
    if changed != EXPECTED_CHANGED_PREIMAGES:
        raise ValueError("unexpected_patch_preimages")
    compatibility = plan["test_compatibility"]
    patch_bytes = source.read(source.PATCHES / compatibility["name"], 128 * 1024)
    if source.sha(patch_bytes) != compatibility["sha256"]:
        raise ValueError("compatibility_patch_pin")
    before = {path: source.sha(tree[path]) for path in compatibility["before"]}
    if before != compatibility["before"]:
        raise ValueError("compatibility_preimage")
    tree = source.transform(tree, patch_bytes)
    after = {path: source.sha(tree[path]) for path in compatibility["after"]}
    if after != compatibility["after"]:
        raise ValueError("compatibility_postimage")
    return {
        "schema": "pamolive.krb5-1.22.5-packaging-probe.v1",
        "packaging_sha256": PACKAGING_SHA256,
        "measured_series": measured,
        "changed_prior_preimages": sorted([name, path] for name, path in changed),
        "compatibility_patch_exact_context": True,
        "all_omitted_patch_semantics_reviewed": False,
        "native_build_verified": False,
        "abi_admitted": False,
        "product_admitted": False,
    }


if __name__ == "__main__":
    print(json.dumps(probe(), sort_keys=True))
