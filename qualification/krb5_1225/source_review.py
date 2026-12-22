"""Bounded N0 review of MIT krb5 1.22.5 against the older source candidate.

This verifies pinned input bytes and exact patch contexts. Detached signature
verification, native builds, ABI, runtime behavior and CVE disposition are separate.
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "deploy" / "krb5-remediation"))
from common import read  # noqa: E402
from source_model import archive_buffers, json_value, sha, transform  # noqa: E402

OLD = ROOT / "deploy/krb5-remediation/materials/krb5-1.22.3.tar.gz"
NEW = ROOT / "qualification/krb5_1225/materials/krb5-1.22.5.tar.gz"
SIGNATURE = ROOT / "qualification/krb5_1225/materials/krb5-1.22.5.tar.gz.asc"
PLAN = ROOT / "deploy/krb5-remediation/patch-plan.json"
PATCHES = ROOT / "deploy/krb5-remediation/rebased-patches"

PINS = {
    OLD: (8758584, "fe90af8441ad9fa9b064b8e53077cefb782a96f8a68276b031dc54af1789ff0b"),
    NEW: (8770773, "b46a99a5e56ea8f027e9315dd0a149f37b72257d56c61d415d6293d43674f43d"),
    SIGNATURE: (833, "48f68c4bec029bb63de792b002cf9e80c64627dcad5023bdab4fe46e0edecf94"),
    PLAN: (None, "209cb75a6f42cbbb0e750bf0f0c1c7a8bc446e65d582736c25e80c00dcdcc33c"),
}
CHANGED_PREIMAGES = {
    "src/include/k5-int.h",
    "src/kprop/kpropd.c",
    "src/plugins/kdb/ldap/libkdb_ldap/ldap_principal2.c",
    "src/plugins/tls/k5tls/openssl.c",
}


def pinned(path):
    limit, digest = PINS[path]
    raw = read(path, limit if limit is not None else 256 * 1024)
    if (limit is not None and len(raw) != limit) or sha(raw) != digest:
        raise ValueError("material_pin")
    return raw


def source_tree(raw, prefix):
    files = archive_buffers(raw, "gz")
    if not all(name.startswith(prefix) for name in files):
        raise ValueError("source_root")
    return {name.removeprefix(prefix): value[0] for name, value in files.items()}


def review():
    old = source_tree(pinned(OLD), "krb5-1.22.3/")
    new = source_tree(pinned(NEW), "krb5-1.22.5/")
    signature = pinned(SIGNATURE)
    if not signature.startswith(b"-----BEGIN PGP SIGNATURE-----\n"):
        raise ValueError("signature_shape")
    plan = json_value(pinned(PLAN))
    if len(plan["series"]) != 16 or plan["upstream"] != "1.22.3":
        raise ValueError("old_plan_identity")
    changed = {name for name in old.keys() & new.keys() if old[name] != new[name]}
    preimages = {name for row in plan["series"] for name in row.get("before", {})}
    counts = (
        len(old),
        len(new),
        len(new.keys() - old.keys()),
        len(old.keys() - new.keys()),
        len(changed),
    )
    if counts != (4598, 4603, 5, 0, 1099) or changed & preimages != CHANGED_PREIMAGES:
        raise ValueError("source_delta")
    applied = []
    tree = dict(new)
    for row in plan["series"]:
        if row["action"] in {"apply", "rebase_exact_source"}:
            patch = PATCHES / row["rebased"]
            patch_bytes = read(patch, 128 * 1024)
            if sha(patch_bytes) != row["rebased_sha256"]:
                raise ValueError("patch_pin")
            tree = transform(tree, patch_bytes)
            applied.append(row["name"])
    if len(applied) != 10:
        raise ValueError("patch_count")
    return {
        "schema": "pamolive.krb5-1.22.5-source-review.v1",
        "old_files": len(old),
        "new_files": len(new),
        "changed_files": len(changed),
        "changed_patch_preimages": sorted(CHANGED_PREIMAGES),
        "old_rebased_patches_with_exact_context": applied,
        "signature_material_pinned": True,
        "gpg_verified_by_this_program": False,
        "native_build_verified": False,
        "abi_admitted": False,
        "product_admitted": False,
        "cve_disposition": False,
    }


if __name__ == "__main__":
    print(json.dumps(review(), sort_keys=True))
