"""Finite candidate materials; Root purpose is not product/ABI admission."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import read, record, write_new
from source_model import PRIMARY, PURPOSE, need, sha

HERE = Path(__file__).resolve().parent

PATCH_PLAN_SHA256 = "50822ea8fc6410a15b414b517a499bf74a138eae1c8bdf534338bbebf7d580b6"

# Historical Debian source metadata for the reviewed packaging delta. This
# snapshot proves provenance; it does not assert that the packaging is current.
DEBIAN_SNAPSHOT = {
    "timestamp": "20261116T000000Z",
    "epoch": 1794787200,
    "InRelease_bytes": 192842,
    "InRelease_sha256": "cba2da35a55d7257ffe32fa9359b7fb4d79cf3f3619257cf3b3656d2f8a00de4",
    "Sources_bytes": 12205596,
    "Sources_sha256": "06c1fc4fe1e954bff5ccdcbcc3fb6612be8985e03f82bf7c9788bf2e75b36cad",
}

MATERIALS = {
    "krb5-1.22.5.tar.gz": (
        8770773,
        "b46a99a5e56ea8f027e9315dd0a149f37b72257d56c61d415d6293d43674f43d",
    ),
    "krb5-1.22.5.tar.gz.asc": (
        833,
        "48f68c4bec029bb63de792b002cf9e80c64627dcad5023bdab4fe46e0edecf94",
    ),
    "MIT-C449-keyserver-untrusted.asc": (
        6717,
        "ec0471ac4181d5f063028831411a31cf31bfe94bdcd6c78baf57dadcb24f2167",
    ),
    "krb5_1.22.1-3.dsc": (3397, "b619af9a52f00c4888e1f53f38d5e147e8c518d1c5b0cda120873fa4ebd4ea77"),
    "krb5_1.22.1-3.debian.tar.xz": (
        111476,
        "519ad7537260ebc450a678b38f00c8deaf0e05d848d0e5cfeef1ddb154663ba8",
    ),
}
ROOT_PURPOSE = {
    "schema": "pamolive.Root.krb5-upgrade-bootstrap/1",
    "purpose": PURPOSE,
    "primary": PRIMARY,
    "signer": PRIMARY,
    "key_sha256": MATERIALS["MIT-C449-keyserver-untrusted.asc"][1],
    "tar_sha256": MATERIALS["krb5-1.22.5.tar.gz"][1],
    "asc_sha256": MATERIALS["krb5-1.22.5.tar.gz.asc"][1],
    "Debian_chain": "trusted-builder-debian-archive-keyring-signed-unstable-Sources-snapshot",
    "Debian_snapshot": DEBIAN_SNAPSHOT,
    "packaging_adaptation_sha256": PATCH_PLAN_SHA256,
    "product_admission": False,
    "operational_GO": False,
}


def material(folder, name):
    need(name in MATERIALS, "material_name")
    size, digest = MATERIALS[name]
    raw = read(Path(folder) / name, size)
    need(len(raw) == size and sha(raw) == digest, "material_bytes")
    return raw


def copy_materials(source, target):
    target = Path(target)
    target.mkdir(mode=0o700)
    for name in MATERIALS:
        write_new(target / name, material(source, name), 0o444)
    record(target / "Root-purpose.json", ROOT_PURPOSE)
