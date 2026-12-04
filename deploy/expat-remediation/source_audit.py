"""DATA-only linkage of Debian code to the complete upstream release, not crypto."""

import io
import re
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import HERE, check_materials, material, need, read, record, sha

# These are local transformations of authenticated 2.10.0, not a new upstream release.
POLICY = "expat-2.10.0-local-five-advisory-v1"
LOCAL_VERSION = "2.10.0-1+pamolive4"
PATCHES = {
    "CVE-2026-124317.patch": "453f41710ea2394887a8fa5f4b3121ebce36ffb5eadcc4404de2e0dbdf204d1a",
    "CVE-2026-128241.patch": "78203c87cb0d854e3a7a6d36840e90c9370070cb2e49e36cb4ce5e01c8a974f1",
    "CVE-2026-137992.patch": "9cd6b667103b698b540f58c4fc06ecbc2f47c8e66060bd3793eeeebc3fc0dd85",
    "CVE-2026-141595.patch": "acce1e96c1f1d8b1148233e79a4031349ee2a5ff85318a7334530c02157808ae",
    "CVE-2026-141596.patch": "c2eefe5bb8461f06a622a19541adaf5af29d9f6ed54cfe43347dd305b6b5ec0b",
}
PATCH_TARGETS = {
    "CVE-2026-124317.patch": {"expat/lib/xmltok.c", "expat/tests/misc_tests.c"},
    "CVE-2026-128241.patch": {"expat/xmlwf/xmltchar.h", "expat/xmlwf/xmlwf.c"},
    "CVE-2026-137992.patch": {"expat/lib/xmlparse.c"},
    "CVE-2026-141595.patch": {"expat/lib/xmlparse.c", "expat/tests/basic_tests.c"},
    "CVE-2026-141596.patch": {
        "expat/lib/entities.h", "expat/lib/xmlparse.c", "expat/tests/misc_tests.c"
    },
}
FILE_PINS = {
    "expat/lib/xmlparse.c": {
        "base_sha256": "9443794afe78dfab5cccf27e803b30359a55dbf9eaadbd54297522b72356833c",
        "post_sha256": "e39c623fccd8f7a1d39930d2c2ba1cbc849382d9c461622ae294884408574366",
    },
    "expat/lib/entities.h": {
        "base_sha256": "ed3546fec0e33f14a99c95753357becfaec7c577965dc442d1cefd437acc5e92",
        "post_sha256": "a932c25aeec55bb2d3a0e714739d89380c0c0f2b3452063466ad51441d89c4e1",
    },
    "expat/lib/xmltok.c": {
        "base_sha256": "44baab2a4970749f6f29992bbbc1b3c62239ef9ec2a20de96332ef4659b9e32d",
        "post_sha256": "07dda873d9d75643f9e4a1b83878ba0230f7782966375449928387c85a62caf8",
    },
    "expat/tests/misc_tests.c": {
        "base_sha256": "a2e4bd074fbd83a87ab298e79a13599e5a4afe65f542d6026a314b98a4ddfd9b",
        "post_sha256": "ddef6dbfaff091f3f5974b41163c1ad61a303bf938e088926f32bc94c235e651",
    },
    "expat/tests/basic_tests.c": {
        "base_sha256": "441a7e5b3919758896b4f46396b0cac774dc109693b5108a07eb122060fa72ca",
        "post_sha256": "2ce9634b8982ca5ade33146669c1370fff8bc145f6d19c9fd50e1713b431377a",
    },
    "expat/xmlwf/xmltchar.h": {
        "base_sha256": "3ca28b7ff0f149de1e022ce4031aed1092a8981cc86e62e45131fa1b04964755",
        "post_sha256": "c92e56aec7e5803b2213e9bcd276515b554041d6474ecabaa7def8a4876d29d5",
    },
    "expat/xmlwf/xmlwf.c": {
        "base_sha256": "12b11917c336ab01e580c17f02018986838482a51f7c61708a50e55cc5e83afc",
        "post_sha256": "94d0aeeb889b06f9cb6e3865427510804216797a5ece71fe60653976e7bc5c37",
    },
}


def transform(files, patches):
    """Apply only exact pinned LF hunks, at their declared positions, without fuzz."""
    need(type(files) is dict and set(files) == set(FILE_PINS), "backport_source_closure")
    need(type(patches) is dict and set(patches) == set(PATCHES), "backport_patch_closure")
    for name, raw in files.items():
        need(type(raw) is bytes and sha(raw) == FILE_PINS[name]["base_sha256"], "backport_preimage")
    made = dict(files)
    seen = set()
    for patch_name, expected in PATCHES.items():
        raw = patches[patch_name]
        need(
            type(raw) is bytes and len(raw) <= 16384 and sha(raw) == expected, "backport_patch_pin"
        )
        lines = raw.splitlines(keepends=True)
        index = 0
        seen_in_patch = set()
        while index < len(lines):
            header = lines[index]
            need(header.startswith(b"--- a/") and header.endswith(b"\n"), "backport_header")
            name = header[6:-1].decode("ascii")
            need(name in PATCH_TARGETS[patch_name] and name not in seen_in_patch,
                 "backport_path_or_duplicate")
            seen_in_patch.add(name)
            seen.add(name)
            need(
                index + 1 < len(lines) and lines[index + 1] == ("+++ b/" + name + "\n").encode(),
                "backport_post_header",
            )
            index += 2
            old, output, position, hunks = made[name].splitlines(keepends=True), [], 0, 0
            while index < len(lines) and lines[index].startswith(b"@@ "):
                match = re.fullmatch(rb"@@ -(\d+),(\d+) \+(\d+),(\d+) @@\n", lines[index])
                need(match is not None, "backport_hunk_header")
                start, old_count, new_start, new_count = map(int, match.groups())
                need(
                    start >= 1 and start - 1 >= position and start - 1 <= len(old),
                    "backport_hunk_position",
                )
                output.extend(old[position : start - 1])
                position = start - 1
                need(len(output) == new_start - 1, "backport_new_position")
                consumed = produced = 0
                index += 1
                while index < len(lines) and not lines[index].startswith((b"@@ ", b"--- a/")):
                    line = lines[index]
                    need(
                        line[:1] in (b" ", b"+", b"-") and line.endswith(b"\n"),
                        "backport_hunk_line",
                    )
                    kind, body = line[:1], line[1:]
                    if kind in (b" ", b"-"):
                        need(position < len(old) and old[position] == body, "backport_context")
                        position += 1
                        consumed += 1
                    if kind in (b" ", b"+"):
                        output.append(body)
                        produced += 1
                    index += 1
                need((consumed, produced) == (old_count, new_count), "backport_hunk_counts")
                hunks += 1
            need(hunks > 0, "backport_missing_hunks")
            output.extend(old[position:])
            made[name] = b"".join(output)
        need(seen_in_patch == PATCH_TARGETS[patch_name], "backport_patch_target_closure")
    need(seen == set(FILE_PINS), "backport_target_closure")
    for name, raw in made.items():
        need(sha(raw) == FILE_PINS[name]["post_sha256"], "backport_postimage")
    return made


def capture_patches():
    return {name: read(HERE / name, 16384) for name in PATCHES}


def proof():
    return {
        "schema": "pamolive.expat-local-backports/1",
        "policy": POLICY,
        "local_package_version": LOCAL_VERSION,
        "patches": PATCHES,
        "files": FILE_PINS,
        "base_authentication_required_before_extraction": True,
        "upstream_signature_covers_local_changes": False,
        "fixed4_admitted": False,
        "new_advisories_admitted": False,
        "product_qualified": False,
        "operational_go": False,
    }


def apply_backports(source, receipt, *, debian):
    # Private authenticated build tree. All inputs are captured and validated before writes.
    root = Path(source)
    targets = {name: root / (name if debian else name.removeprefix("expat/")) for name in FILE_PINS}
    captured = {name: read(path, 1024**2) for name, path in targets.items()}
    result = transform(captured, capture_patches())
    for name, path in targets.items():
        need(read(path, 1024**2) == captured[name], "backport_source_changed")
    for name, path in targets.items():
        need(path.write_bytes(result[name]) == len(result[name]), "backport_short_write")
    for name, path in targets.items():
        need(read(path, 1024**2) == result[name], "backport_write_postimage")
    value = proof()
    record(receipt, value)
    return value


def member(raw, name):
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        found = [r for r in archive if r.name == name]
        need(len(found) == 1 and found[0].isfile() and found[0].size <= 1024**2, "source_entry")
        return archive.extractfile(found[0]).read(1024**2 + 1)


def audit(materials):
    materials = Path(materials)
    check_materials(materials)
    debian = material(materials, "expat_2.10.0.orig.tar.gz")
    upstream = material(materials, "expat-2.10.0.tar.gz")
    evidence = {}
    for name in ("lib/xmlparse.c", "Changes", "tests/acc_tests.c", "tests/alloc_tests.c"):
        left = member(debian, "libexpat-R_2_10_0/expat/" + name)
        right = member(upstream, "expat-2.10.0/" + name)
        need(left == right, "debian_upstream_code_difference")
        evidence[name] = sha(left)
    code = member(upstream, "expat-2.10.0/lib/xmlparse.c").decode()
    for token in ("size_t attIndex = 0;", "size_t nPrefixes = 0;", "if (attIndex > INT_MAX)"):
        need(code.count(token) == 1, "overflow_fix_source_shape")
    changes = member(upstream, "expat-2.10.0/Changes").decode()
    release = changes.split("Release 2.9.0")[0]
    for number in ("113351", "115506", "117610", "118370", "1439"):
        need(number in release, "complete_release_security_note")
    originals = {}
    for name in FILE_PINS:
        left = member(debian, "libexpat-R_2_10_0/" + name)
        right = member(upstream, "expat-2.10.0/" + name.removeprefix("expat/"))
        need(left == right, "backport_debian_upstream_difference")
        originals[name] = left
    transform(originals, capture_patches())
    return {
        "local_backports": proof(),
        "equal_source_hashes": evidence,
        "overflow_checks": "source only; no huge trigger executed",
        "crypto_or_runtime_proved": False,
    }


if __name__ == "__main__":
    need(len(sys.argv) == 3, "usage_materials_new_report")
    from authenticate import main as authenticate

    output = Path(sys.argv[2])
    authenticate(sys.argv[1], output.with_name(output.name + ".authentication"))
    record(output, audit(sys.argv[1]))
