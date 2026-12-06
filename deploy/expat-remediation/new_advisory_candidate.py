"""Pinned source backports for three upstream Expat fixes; no CVE admission."""

from pathlib import Path

import source_audit
from common import HERE, check_materials, material, need, read, record, sha

SCHEMA = "pamolive.expat-three-advisory-local-backports/1"
LOCAL_VERSION = "2.10.0-1+pamolive3"
RELEASE_SHA256 = "5466a341f9c692ef7a958a6881311be597f8e1ce345984cf78414f54793dea4c"

# The PR diffs were fetched from the official libexpat repository. The local
# files below are exact LF rebases onto 2.10.0 plus the existing two local
# backports, not byte-identical copies of the PR diffs.
UPSTREAM = (
    {"pr": 1537, "merge_commit": "ae1ada35c87169f48202ac37b007c27c92cc5a61",
     "diff_sha256": "9391b67e603ec4e67f082b7cc3ffac93c42ab583f8df7ba51c992f720012e4c3"},
    {"pr": 1535, "merge_commit": "d6febd894fd9e1df62af203d16bd478f7e7e50b4",
     "diff_sha256": "dfca54c32148a0d6d42f9addd8a69734c2cce3450ab7f4caba21717277264ab2"},
    {"pr": 1545, "merge_commit": "c878885fe8fbee8b63ab2d7068be70c83cd7f1b4",
     "diff_sha256": "bb8ed7773937b38537c43bd170d1c435be98319cccefe1ea000429511bb3b15e"},
)

PATCHES = {
    "CVE-2026-137992.patch": "9cd6b667103b698b540f58c4fc06ecbc2f47c8e66060bd3793eeeebc3fc0dd85",
    "CVE-2026-141595.patch": "79f199e93e452c0a0f1b550aa4d1d1d79085814258164dc3001c8ec4a11f7412",
    "CVE-2026-141596.patch": "fb290adc9d38fa50458d5d7b6d15cc499c92d7027bd85d667943dd42ca6c998e",
}

FILE_PINS = {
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
}

PATCH_STEPS = (
    {"name": "CVE-2026-137992.patch", "sha256": PATCHES["CVE-2026-137992.patch"],
     "files": {"expat/lib/xmlparse.c": {
         "pre_sha256": FILE_PINS["expat/lib/xmlparse.c"]["pre_sha256"],
         "post_sha256": "de5596a09109619acfa7412283c506aa09549b9a97658ef174dce7b11cd9afd6"}}},
    {"name": "CVE-2026-141595.patch", "sha256": PATCHES["CVE-2026-141595.patch"],
     "files": {
         "expat/lib/xmlparse.c": {
             "pre_sha256": "de5596a09109619acfa7412283c506aa09549b9a97658ef174dce7b11cd9afd6",
             "post_sha256": "8c7a367763926623d2d165a167206f34b725526b190335a1ef608fef8ab2f4d9"},
         "expat/tests/basic_tests.c": {
             "pre_sha256": FILE_PINS["expat/tests/basic_tests.c"]["pre_sha256"],
             "post_sha256": FILE_PINS["expat/tests/basic_tests.c"]["post_sha256"]}}},
    {"name": "CVE-2026-141596.patch", "sha256": PATCHES["CVE-2026-141596.patch"],
     "files": {
         "expat/lib/entities.h": {
             "pre_sha256": FILE_PINS["expat/lib/entities.h"]["pre_sha256"],
             "post_sha256": FILE_PINS["expat/lib/entities.h"]["post_sha256"]},
         "expat/lib/xmlparse.c": {
             "pre_sha256": "8c7a367763926623d2d165a167206f34b725526b190335a1ef608fef8ab2f4d9",
             "post_sha256": FILE_PINS["expat/lib/xmlparse.c"]["post_sha256"]},
         "expat/tests/misc_tests.c": {
             "pre_sha256": FILE_PINS["expat/tests/misc_tests.c"]["pre_sha256"],
             "post_sha256": FILE_PINS["expat/tests/misc_tests.c"]["post_sha256"]}}},
)


def capture_patches():
    return {name: read(HERE / name, 16384) for name in PATCHES}


def pinned_inputs(materials):
    """Use the pinned release plus existing local transforms, without claiming GPG."""
    check_materials(materials)
    release = material(materials, "expat-2.10.0.tar.gz")
    need(sha(release) == RELEASE_SHA256, "candidate_release_sha256")
    old_files = {
        name: source_audit.member(release, "expat-2.10.0/" + name.removeprefix("expat/"))
        for name in source_audit.FILE_PINS
    }
    existing = source_audit.transform(old_files, source_audit.capture_patches())
    files = {
        name: source_audit.member(release, "expat-2.10.0/" + name.removeprefix("expat/"))
        for name in FILE_PINS if name != "expat/tests/misc_tests.c"
    }
    files["expat/tests/misc_tests.c"] = existing["expat/tests/misc_tests.c"]
    for name, body in files.items():
        need(sha(body) == FILE_PINS[name]["pre_sha256"], "candidate_source_preimage")
    return files


def transform(files, patches):
    need(type(files) is dict and set(files) == set(FILE_PINS), "candidate_source_closure")
    for name, body in files.items():
        need(type(body) is bytes and sha(body) == FILE_PINS[name]["pre_sha256"],
             "candidate_source_preimage")
    made = source_audit.transform_pinned_sequence(files, patches, PATCH_STEPS)
    for name, body in made.items():
        need(sha(body) == FILE_PINS[name]["post_sha256"], "candidate_source_postimage")
    return made


def proof():
    return {
        "schema": SCHEMA,
        "local_package_version": LOCAL_VERSION,
        "release_sha256": RELEASE_SHA256,
        "upstream": UPSTREAM,
        "local_patches": PATCHES,
        "source_files": FILE_PINS,
        "old_local_patches_preserved": True,
        "source_only_receipt": True,
        "upstream_signature_covers_local_rebase": False,
        "signature_reverified_here": False,
        "binary_built": False,
        "advisories_admitted": False,
        "product_qualified": False,
    }


def apply_backports(source, receipt, *, debian):
    """Apply the three pinned source deltas after the older two, before build."""
    root = Path(source)
    targets = {
        name: root / (name if debian else name.removeprefix("expat/"))
        for name in FILE_PINS
    }
    captured = {name: read(path, 1024**2) for name, path in targets.items()}
    result = transform(captured, capture_patches())
    for name, path in targets.items():
        need(read(path, 1024**2) == captured[name], "candidate_source_changed")
    for name, path in targets.items():
        need(path.write_bytes(result[name]) == len(result[name]), "candidate_short_write")
    for name, path in targets.items():
        need(read(path, 1024**2) == result[name], "candidate_write_postimage")
    value = proof()
    record(receipt, value)
    return value


if __name__ == "__main__":
    raise SystemExit("source backport module is not a standalone build entrypoint")
