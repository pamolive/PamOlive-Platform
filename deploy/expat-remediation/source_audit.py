"""DATA-only linkage of Debian code to the complete upstream release, not crypto."""

import io
import re
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import HERE, check_materials, material, need, read, record, sha

# These are local transformations of authenticated 2.10.0, not a new upstream release.
POLICY = "expat-2.10.0-local-two-advisory-v1"
LOCAL_VERSION = "2.10.0-1+pamolive2"
PATCHES = {
    "CVE-2026-124317.patch": "453f41710ea2394887a8fa5f4b3121ebce36ffb5eadcc4404de2e0dbdf204d1a",
    "CVE-2026-128241.patch": "78203c87cb0d854e3a7a6d36840e90c9370070cb2e49e36cb4ce5e01c8a974f1",
}
FILE_PINS = {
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
}

# Each stage pins the exact bytes it consumes and produces.  The current two
# stages touch disjoint files; later backports may revisit a file only by
# declaring its preceding stage's postimage as their own preimage.
PATCH_STEPS = (
    {
        "name": "CVE-2026-124317.patch",
        "sha256": PATCHES["CVE-2026-124317.patch"],
        "files": {
            "expat/lib/xmltok.c": {
                "pre_sha256": "44baab2a4970749f6f29992bbbc1b3c62239ef9ec2a20de96332ef4659b9e32d",
                "post_sha256": "07dda873d9d75643f9e4a1b83878ba0230f7782966375449928387c85a62caf8",
            },
            "expat/tests/misc_tests.c": {
                "pre_sha256": "a2e4bd074fbd83a87ab298e79a13599e5a4afe65f542d6026a314b98a4ddfd9b",
                "post_sha256": "828923bf773317386dff577ccf26c0e2b04d3b6762fdd633bbe6324214a13dcf",
            },
        },
    },
    {
        "name": "CVE-2026-128241.patch",
        "sha256": PATCHES["CVE-2026-128241.patch"],
        "files": {
            "expat/xmlwf/xmltchar.h": {
                "pre_sha256": "3ca28b7ff0f149de1e022ce4031aed1092a8981cc86e62e45131fa1b04964755",
                "post_sha256": "c92e56aec7e5803b2213e9bcd276515b554041d6474ecabaa7def8a4876d29d5",
            },
            "expat/xmlwf/xmlwf.c": {
                "pre_sha256": "12b11917c336ab01e580c17f02018986838482a51f7c61708a50e55cc5e83afc",
                "post_sha256": "94d0aeeb889b06f9cb6e3865427510804216797a5ece71fe60653976e7bc5c37",
            },
        },
    },
)


WINDOWS_RESERVED = {"CON", "PRN", "AUX", "NUL"} | {
    f"{prefix}{number}" for prefix in ("COM", "LPT") for number in range(1, 10)
}


def safe_patch_component(value):
    """Use one unambiguous ASCII filename on POSIX and Windows."""
    return (type(value) is str and 1 <= len(value) <= 128 and
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", value) is not None and
            ".." not in value and not value.endswith(".") and
            value.split(".", 1)[0].upper() not in WINDOWS_RESERVED)


def safe_source_name(value):
    return (type(value) is str and len(value) <= 512 and
            value.startswith("expat/") and
            all(safe_patch_component(part) for part in value.split("/")))


def transform_pinned_sequence(files, patches, steps):
    """Apply a closed ordered patch sequence with per-stage image identities."""
    need(type(files) is dict and 1 <= len(files) <= 32 and
         all(safe_source_name(name) and type(body) is bytes
             for name, body in files.items()) and
         len({name.casefold() for name in files}) == len(files),
         "backport_step_source_closure")
    need(type(steps) in (list, tuple) and 1 <= len(steps) <= 16,
         "backport_step_count")
    names = [step.get("name") if type(step) is dict else None for step in steps]
    need(all(safe_patch_component(name) and name.endswith(".patch")
             for name in names), "backport_step_name_invalid")
    need(len({name.casefold() for name in names}) == len(names),
         "backport_step_name_duplicate")
    need(type(patches) is dict and set(patches) == set(names),
         "backport_patch_closure")
    made = dict(files)
    touched = set()
    for step in steps:
        need(set(step) == {"name", "sha256", "files"} and
             type(step["sha256"]) is str and
             re.fullmatch(r"[0-9a-f]{64}", step["sha256"]) and
             type(step["files"]) is dict and 1 <= len(step["files"]) <= 32,
             "backport_step_metadata")
        targets = step["files"]
        need(set(targets) <= set(made) and all(
            type(pins) is dict and set(pins) == {"pre_sha256", "post_sha256"}
            and all(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value)
                    for value in pins.values()) for pins in targets.values()),
            "backport_step_source_closure")
        for name, pins in targets.items():
            need(sha(made[name]) == pins["pre_sha256"], "backport_step_preimage")
        raw = patches[step["name"]]
        need(type(raw) is bytes and len(raw) <= 16384 and
             sha(raw) == step["sha256"], "backport_patch_pin")
        lines, index, seen = raw.splitlines(keepends=True), 0, set()
        while index < len(lines):
            header = lines[index]
            need(header.startswith(b"--- a/") and header.endswith(b"\n"),
                 "backport_header")
            name = header[6:-1].decode("ascii")
            need(name in targets and name not in seen,
                 "backport_step_path_or_duplicate")
            seen.add(name)
            need(index + 1 < len(lines) and
                 lines[index + 1] == ("+++ b/" + name + "\n").encode(),
                 "backport_post_header")
            index += 2
            old, output, position, hunks = made[name].splitlines(keepends=True), [], 0, 0
            while index < len(lines) and lines[index].startswith(b"@@ "):
                match = re.fullmatch(rb"@@ -(\d+),(\d+) \+(\d+),(\d+) @@\n", lines[index])
                need(match is not None, "backport_hunk_header")
                start, old_count, new_start, new_count = map(int, match.groups())
                # Unified diff records the preceding line for a zero-count side.
                # Its position is therefore start, not start - 1.
                old_position = start if old_count == 0 else start - 1
                new_position = new_start if new_count == 0 else new_start - 1
                need(old_count + new_count > 0 and
                     start >= (0 if old_count == 0 else 1) and
                     new_start >= (0 if new_count == 0 else 1) and
                     old_position >= position and old_position <= len(old),
                     "backport_hunk_position")
                output.extend(old[position:old_position])
                position = old_position
                need(len(output) == new_position, "backport_new_position")
                consumed = produced = 0
                index += 1
                while index < len(lines) and not lines[index].startswith((b"@@ ", b"--- a/")):
                    line = lines[index]
                    need(line[:1] in (b" ", b"+", b"-") and line.endswith(b"\n"),
                         "backport_hunk_line")
                    kind, body = line[:1], line[1:]
                    if kind in (b" ", b"-"):
                        need(position < len(old) and old[position] == body,
                             "backport_context")
                        position += 1
                        consumed += 1
                    if kind in (b" ", b"+"):
                        output.append(body)
                        produced += 1
                    index += 1
                need((consumed, produced) == (old_count, new_count),
                     "backport_hunk_counts")
                hunks += 1
            need(hunks > 0, "backport_missing_hunks")
            output.extend(old[position:])
            made[name] = b"".join(output)
        need(seen == set(targets), "backport_step_path_closure")
        for name, pins in targets.items():
            need(sha(made[name]) == pins["post_sha256"], "backport_step_postimage")
        touched.update(seen)
    need(touched == set(files), "backport_step_path_closure")
    return made


def transform(files, patches):
    """Apply only exact pinned LF hunks, at their declared positions, without fuzz."""
    need(type(files) is dict and set(files) == set(FILE_PINS), "backport_source_closure")
    need(type(patches) is dict and set(patches) == set(PATCHES), "backport_patch_closure")
    for name, raw in files.items():
        need(type(raw) is bytes and sha(raw) == FILE_PINS[name]["base_sha256"], "backport_preimage")
    made = transform_pinned_sequence(files, patches, PATCH_STEPS)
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
    import new_advisory_candidate
    import short_read_candidate
    import utf16_boundary_candidate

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
    new_advisory_candidate.transform(
        new_advisory_candidate.pinned_inputs(materials),
        new_advisory_candidate.capture_patches(),
    )
    utf16_boundary_candidate.transform(
        utf16_boundary_candidate.pinned_input(materials),
        read(HERE / utf16_boundary_candidate.PATCH, 16384),
    )
    short_read_candidate.transform(short_read_candidate.pinned_input(materials))
    return {
        "local_backports": proof(),
        "new_advisory_backports": new_advisory_candidate.proof(),
        "utf16_boundary_backport": utf16_boundary_candidate.proof(),
        "short_read_backport": short_read_candidate.proof(),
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
