"""Linux-only, test-only red/green oracle for CVE-2026-137992."""

import io
import json
import os
import shutil
import stat
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import new_advisory_candidate as candidate
import source_audit
from authenticate import main as authenticate
from common import ENV, HERE, command, material, need, read, record, sha, write_new

SCHEMA = "pamolive.expat-137992-native-oracle/1"
TARGET = "expat/lib/xmlparse.c"
PATCH = "CVE-2026-137992.patch"
DEFINITION = b"static int\ndefineAttribute(ELEMENT_TYPE *type, ATTRIBUTE_ID *attId,"
INCREMENT = b"  type->nDefaultAtts += 1;\n  return 1;"
GLOBAL = b"size_t pamolive_oracle_default_att_highwater = 0;\n\n"
COUNT = b"""  type->nDefaultAtts += 1;
  if (type->nDefaultAtts > pamolive_oracle_default_att_highwater)
    pamolive_oracle_default_att_highwater = type->nDefaultAtts;
  return 1;"""
ORACLE_ENV = ENV | {
    "CC": "/usr/bin/gcc",
    "CFLAGS": "-O1 -g -std=c11 -fsanitize=undefined -fno-sanitize-recover=all",
    "LDFLAGS": "-fsanitize=undefined",
    "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=0",
}
BUILD_AS_BYTES = 1024**3
TOOL_PATHS = ("/usr/bin/prlimit", "/bin/sh", "/usr/bin/gcc", "/usr/bin/make")


def verified_mounts(output, work):
    """Fail before extraction unless the two bounded tmpfs policies are effective."""
    need(os.name == "posix", "oracle_mount_platform")
    names = ("ST_RDONLY", "ST_NOSUID", "ST_NODEV", "ST_NOEXEC")
    bits = {name: getattr(os, name, None) for name in names}
    need(all(type(value) is int and value > 0 for value in bits.values()),
         "oracle_mount_flags_unavailable")

    def facts(path):
        info = os.statvfs(path)
        need(type(info.f_flag) is int and type(info.f_blocks) is int
             and type(info.f_frsize) is int and info.f_blocks > 0
             and info.f_frsize > 0, "oracle_mount_facts")
        return {"readonly": bool(info.f_flag & bits["ST_RDONLY"]),
                "nosuid": bool(info.f_flag & bits["ST_NOSUID"]),
                "nodev": bool(info.f_flag & bits["ST_NODEV"]),
                "noexec": bool(info.f_flag & bits["ST_NOEXEC"]),
                "capacity_bytes": info.f_blocks * info.f_frsize}

    receipts, workspace = facts(output), facts(work)
    separate = os.stat(output).st_dev != os.stat(work).st_dev
    need(separate and receipts["noexec"] and not workspace["noexec"]
         and all(row["nosuid"] and row["nodev"] and not row["readonly"]
                 for row in (receipts, workspace))
         and 0 < receipts["capacity_bytes"] <= 128 * 1024**2
         and 0 < workspace["capacity_bytes"] <= 384 * 1024**2,
         "oracle_mount_policy")
    return {"schema": "pamolive.expat-137992-mounts/1",
            "output": receipts, "workspace": workspace,
            "separate_device": True, "product_qualified": False}


def toolchain_identity():
    result = {}
    for name in TOOL_PATHS:
        path = Path(name).resolve(strict=True)
        info = path.stat()
        need(stat.S_ISREG(info.st_mode) and info.st_uid == 0, "oracle_tool_owner")
        result[name] = {"target": str(path), "sha256": sha(read(path, 64 * 1024**2))}
    return result


def extract_upstream(raw, destination):
    """Only regular files/directories from the authenticated release archive."""
    need(type(raw) is bytes and sha(raw) == candidate.RELEASE_SHA256,
         "oracle_release_pin")
    source = destination / "expat"
    source.mkdir(parents=True, mode=0o700)
    seen, total = set(), 0
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        for row in archive:
            if row.name == "expat-2.10.0":
                need(row.isdir(), "oracle_tar_root")
                continue
            need(row.name.startswith("expat-2.10.0/"), "oracle_tar_root")
            name = row.name.removeprefix("expat-2.10.0/").rstrip("/")
            relative = Path(name)
            need(name and not relative.is_absolute() and ".." not in relative.parts
                 and name not in seen, "oracle_tar_path")
            seen.add(name)
            need(len(seen) <= 3000 and (row.isdir() or row.isfile())
                 and row.mode & 0o6000 == 0, "oracle_tar_type")
            total += row.size
            need(total <= 16 * 1024**2, "oracle_tar_budget")
            target = source / relative
            if row.isdir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                body = archive.extractfile(row).read(row.size + 1)
                need(len(body) == row.size, "oracle_tar_file_size")
                write_new(target, body, row.mode & 0o777)
    need(100 <= len(seen) <= 3000 and (source / "configure").is_file(),
         "oracle_configure_missing")
    return source


def bounded_build_command(args, cwd, log, *, seconds, cap):
    """Apply CPU/address-space limits to configure, make and the compiler."""
    need(type(seconds) is int and 0 < seconds <= 300 and
         type(cap) is int and 0 < cap <= 8 * 1024**2, "oracle_command_budget")
    return command(["/usr/bin/prlimit", f"--as={BUILD_AS_BYTES}",
                    f"--cpu={seconds}", "--", *args], cwd, log,
                   seconds=seconds, cap=cap, env=ORACLE_ENV)


def patched_pair(before, patch):
    """The only production-source delta is the exact first pinned patch."""
    expected_before = candidate.PATCH_STEPS[0]["files"][TARGET]["pre_sha256"]
    need(type(before) is bytes and sha(before) == expected_before,
         "oracle_preimage")
    need(type(patch) is bytes and sha(patch) == candidate.PATCHES[PATCH], "oracle_patch_pin")
    after = source_audit.transform_pinned_sequence(
        {TARGET: before}, {PATCH: patch}, (candidate.PATCH_STEPS[0],)
    )[TARGET]
    need(sha(after) == candidate.PATCH_STEPS[0]["files"][TARGET]["post_sha256"],
         "oracle_postimage")
    return after


def instrument(raw):
    """Identical observation-only addition to the two private build trees."""
    need(type(raw) is bytes and b"pamolive_oracle_default_att_highwater" not in raw,
         "oracle_instrument_already_present")
    need(raw.count(DEFINITION) == 1 and raw.count(INCREMENT) == 1,
         "oracle_instrument_anchor")
    return raw.replace(DEFINITION, GLOBAL + DEFINITION).replace(INCREMENT, COUNT)


def require_instrumented_source(root, expected):
    need(sha(read(root / TARGET, 1024**2)) == expected,
         "oracle_build_source_changed")


def tree_digest(root):
    rows = []
    for path in sorted(root.rglob("*")):
        name = path.relative_to(root).as_posix()
        if path.is_symlink():
            need(path.resolve(strict=True).is_relative_to(root.resolve(strict=True)),
                 "oracle_tree_link_escape")
            rows.append((name, "link:" + os.readlink(path)))
        elif path.is_file():
            rows.append((name, "file:" + sha(read(path, 8 * 1024**2))))
        else:
            need(path.is_dir(), "oracle_tree_type")
    need(100 <= len(rows) <= 3000, "oracle_tree_count")
    return dict(rows)


def source_closure(before, after):
    left, right = tree_digest(before), tree_digest(after)
    need(set(left) == set(right), "oracle_tree_closure")
    changed = {name for name in left if left[name] != right[name]}
    need(changed == {TARGET}, "oracle_only_one_source_delta")
    need(left[TARGET] == "file:" + candidate.PATCH_STEPS[0]["files"][TARGET]["pre_sha256"]
         and right[TARGET] == "file:" + candidate.PATCH_STEPS[0]["files"][TARGET]["post_sha256"],
         "oracle_tree_pins")
    return {"files": len(left), "changed": [TARGET],
            "before_tree_sha256": sha(json.dumps(left, sort_keys=True).encode()),
            "after_tree_sha256": sha(json.dumps(right, sort_keys=True).encode()),
            "pre_sha256": left[TARGET].removeprefix("file:"),
            "post_sha256": right[TARGET].removeprefix("file:")}


def validate_results(rows):
    need(type(rows) is dict and set(rows) == {"before", "after"}, "oracle_result_shape")
    for phase in ("before", "after"):
        cases = rows[phase]
        need(type(cases) is dict and set(cases) == {16, 256}, "oracle_case_closure")
        for n, facts in cases.items():
            need(type(facts) is dict and set(facts) == {"n", "highwater", "elements", "attributes"}
                 and all(type(value) is int for value in facts.values()),
                 "oracle_case_shape")
            need(facts == {"n": n, "highwater": n if phase == "before" else 1,
                           "elements": 1, "attributes": 0}, "oracle_default_att_growth")
    return {"before": [rows["before"][n]["highwater"] for n in (16, 256)],
            "after": [rows["after"][n]["highwater"] for n in (16, 256)]}


def native_case(source, output, phase, n):
    binary = source / "expat" / "oracle-137992"
    label = f"{phase}-{n}"
    raw = command([str(binary), str(n)], source, output / label, seconds=5,
                  cap=16384, env=ORACLE_ENV)
    facts = json.loads(raw)
    need(type(facts) is dict, "oracle_json_shape")
    return facts


def build(source, output):
    root = source / "expat"
    need(root.is_dir() and (root / "configure").is_file(), "oracle_build_source")
    output.mkdir(mode=0o700)
    bounded_build_command(["/bin/sh", str(root / "configure"), "--disable-shared",
                           "--enable-static", "--disable-maintainer-mode"],
                          root, output / "configure", seconds=120, cap=2 * 1024**2)
    bounded_build_command(["/usr/bin/make", "-j1"], root, output / "build",
                          seconds=300, cap=8 * 1024**2)
    bounded_build_command(["/usr/bin/gcc", "-std=c11", "-O1", "-g", "-Wall",
                           "-Wextra", "-Werror", "-fsanitize=undefined",
                           "-fno-sanitize-recover=all", "-I" + str(root / "lib"),
                           str(HERE / "expat_137992_oracle.c"),
                           str(root / "lib/.libs/libexpat.a"), "-lm", "-o",
                           str(root / "oracle-137992")], root, output / "compile",
                          seconds=60, cap=2 * 1024**2)


def main(materials, output, workspace):
    materials, output = Path(materials).resolve(), Path(output).resolve()
    work = Path(workspace).resolve()
    need(work != output and not work.is_relative_to(output)
         and not output.is_relative_to(work), "oracle_work_separation")
    output.mkdir(mode=0o700)
    work.mkdir(mode=0o700)
    record(output / "MOUNTS.json", verified_mounts(output, work))
    authenticate(materials, output / "authentication")
    equivalence = source_audit.audit(materials)
    need(equivalence["equal_source_hashes"]["lib/xmlparse.c"]
         == candidate.PATCH_STEPS[0]["files"][TARGET]["pre_sha256"],
         "oracle_debian_upstream_equivalence")
    record(output / "SOURCE-EQUIVALENCE.json", equivalence)
    before, after = work / "before", work / "after"
    extract_upstream(material(materials, "expat-2.10.0.tar.gz"), before)
    source_audit.apply_backports(before / "expat", output / "LOCAL-BACKPORTS.json",
                                 debian=False)
    shutil.copytree(before, after, symlinks=True)
    target = after / TARGET
    original = read(target, 1024**2)
    patched = patched_pair(original, read(HERE / PATCH, 16384))
    need(read(target, 1024**2) == original, "oracle_source_changed")
    target.write_bytes(patched)
    closure = source_closure(before, after)
    for root, raw in ((before, original), (after, patched)):
        path = root / TARGET
        need(read(path, 1024**2) == raw, "oracle_source_changed")
        observed = instrument(raw)
        path.write_bytes(observed)
        need(read(path, 1024**2) == observed, "oracle_instrument_write")
    expected_sources = {"before": sha(instrument(original)),
                        "after": sha(instrument(patched))}
    tools_before = toolchain_identity()
    fixture_sha256 = sha(read(HERE / "expat_137992_oracle.c", 1024**2))
    rows = {}
    for phase, root in (("before", before), ("after", after)):
        require_instrumented_source(root, expected_sources[phase])
        build(root, output / (phase + "-build"))
        require_instrumented_source(root, expected_sources[phase])
        rows[phase] = {n: native_case(root, output, phase, n) for n in (16, 256)}
    need(toolchain_identity() == tools_before, "oracle_toolchain_changed")
    need(sha(read(HERE / "expat_137992_oracle.c", 1024**2)) == fixture_sha256,
         "oracle_fixture_changed")
    growth = validate_results(rows)
    record(output / "ORACLE-137992.json", {
        "schema": SCHEMA, "source": closure, "test_only_instrumentation": True,
        "instrumented_sha256": expected_sources, "toolchain": tools_before,
        "fixture_sha256": fixture_sha256,
        "metric": "maximum DEFAULT_ATTRIBUTE entries for one element type",
        "growth": growth, "n": [16, 256], "UBSan": True,
        "native_regression_only": True, "product_qualified": False,
        "advisory_admitted": False,
    })


if __name__ == "__main__":
    from common import need
    need(len(sys.argv) == 4, "usage_materials_new_output_new_workspace")
    main(*sys.argv[1:])
