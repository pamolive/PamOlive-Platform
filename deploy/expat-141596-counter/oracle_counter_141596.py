"""Private diagnostic counter-witness: Expat 2.10.0 plus every local fix but #1545.

This never builds a package, changes a product image, or admits an advisory.
Only a specific parser-status or callback-text mismatch counts as divergence.
"""

import json
import os
import re
import shutil
import stat
import sys
from pathlib import Path

sys.path.insert(
    0,
    str(Path("/opt/expat4") if Path(__file__).resolve().parent == Path("/counter")
        else Path(__file__).resolve().parent.parent / "expat-remediation"),
)

import bounded_io
import new_advisory_candidate as recent
import oracle_137992
import short_read_candidate
import source_audit
import utf16_boundary_candidate
from authenticate import main as authenticate
from common import ENV, HERE, command, material, need, read, record, sha

SCHEMA = "pamolive.expat-141596-private-counter-witness/1"
SOURCE_PINS = {
    "lib/xmlparse.c": recent.PATCH_STEPS[1]["files"]["expat/lib/xmlparse.c"]["post_sha256"],
    "lib/entities.h": recent.FILE_PINS["expat/lib/entities.h"]["pre_sha256"],
    "tests/basic_tests.c": recent.FILE_PINS["expat/tests/basic_tests.c"]["post_sha256"],
    "tests/misc_tests.c": recent.FILE_PINS["expat/tests/misc_tests.c"]["pre_sha256"],
    "lib/xmltok.c": utf16_boundary_candidate.POST_SHA256,
    "lib/random_dev_urandom.c": short_read_candidate.SOURCE_POST_SHA256,
    "xmlwf/xmltchar.h": source_audit.FILE_PINS["expat/xmlwf/xmltchar.h"]["post_sha256"],
    "xmlwf/xmlwf.c": source_audit.FILE_PINS["expat/xmlwf/xmlwf.c"]["post_sha256"],
}
GREEN_STEP = recent.PATCH_STEPS[2]
GREEN_TARGETS = {
    name.removeprefix("expat/"): pins for name, pins in GREEN_STEP["files"].items()
}
GREEN_PINS = SOURCE_PINS | {
    name: pins["post_sha256"] for name, pins in GREEN_TARGETS.items()
}
ORACLE = HERE / "expat_141596_oracle.c"
ENV_BUILD = ENV | {"CC": "/usr/bin/gcc", "CFLAGS": "-O1 -g -std=c11"}
SEMANTIC = re.compile(
    rb"CVE-2026-141596 (wellformed|malformed): "
    rb"(parser status or error mismatch|callback text mismatch)\n\Z"
)
LOADER = Path("/lib64/ld-linux-x86-64.so.2")
AS_LIMIT = 1024**3


def require_source_pins(source, pins=None):
    pins = SOURCE_PINS if pins is None else pins
    facts = {}
    for name, expected in pins.items():
        observed = sha(read(source / name, 1024**2))
        need(observed == expected, "counter_source_pin_" + name.replace("/", "_"))
        facts[name] = observed
    return facts


def apply_prior_recent(source):
    """Use exactly #1537 and #1535; never apply #1545 to this tree."""
    steps = recent.PATCH_STEPS[:2]
    names = {name for step in steps for name in step["files"]}
    need(names == {"expat/lib/xmlparse.c", "expat/tests/basic_tests.c"},
         "counter_recent_step_closure")
    before = {name: read(source / name.removeprefix("expat/"), 1024**2)
              for name in names}
    patches = {step["name"]: read(HERE / step["name"], 16384) for step in steps}
    made = source_audit.transform_pinned_sequence(
        before, patches, steps
    )
    for name, body in made.items():
        target = source / name.removeprefix("expat/")
        need(read(target, 1024**2) == before[name], "counter_recent_source_changed")
        need(target.write_bytes(body) == len(body), "counter_recent_short_write")
        need(read(target, 1024**2) == body, "counter_recent_readback")


def prepare_source(materials, work, output):
    authenticate(materials, output / "authentication")
    source = oracle_137992.extract_upstream(
        material(materials, "expat-2.10.0.tar.gz"), work / "release"
    )
    source_audit.apply_backports(source, output / "old-backports.json", debian=False)
    apply_prior_recent(source)
    utf16_boundary_candidate.apply_backport(
        source, output / "utf16-backport.json", debian=False
    )
    short_read_candidate.apply_backport(
        source, output / "short-read-backport.json", debian=False
    )
    return source, require_source_pins(source)


def closed_pair(red, green):
    left, right = oracle_137992.tree_digest(red), oracle_137992.tree_digest(green)
    need(set(left) == set(right), "counter_pair_tree_closure")
    changed = {name for name in left if left[name] != right[name]}
    need(changed == set(GREEN_TARGETS), "counter_pair_only_1545")
    for name, pins in GREEN_TARGETS.items():
        need(left[name] == "file:" + pins["pre_sha256"]
             and right[name] == "file:" + pins["post_sha256"],
             "counter_pair_source_pin")
    return {"files": len(left), "changed": sorted(changed),
            "red_tree_sha256": sha(json.dumps(left, sort_keys=True).encode()),
            "green_tree_sha256": sha(json.dumps(right, sort_keys=True).encode())}


def make_green_source(red, green):
    need(not green.exists() and not green.is_symlink(), "counter_green_destination")
    shutil.copytree(red, green)
    need(oracle_137992.tree_digest(red) == oracle_137992.tree_digest(green),
         "counter_green_clone")
    need(set(GREEN_TARGETS) == {"lib/entities.h", "lib/xmlparse.c",
                                "tests/misc_tests.c"}, "counter_green_target_closure")
    before = {"expat/" + name: read(green / name, 1024**2)
              for name in GREEN_TARGETS}
    patch = read(HERE / GREEN_STEP["name"], 16384)
    made = source_audit.transform_pinned_sequence(
        before, {GREEN_STEP["name"]: patch}, (GREEN_STEP,)
    )
    for name, body in made.items():
        target = green / name.removeprefix("expat/")
        need(read(target, 1024**2) == before[name], "counter_green_source_changed")
        need(target.write_bytes(body) == len(body), "counter_green_short_write")
        need(read(target, 1024**2) == body, "counter_green_readback")
    require_source_pins(green, GREEN_PINS)
    return closed_pair(red, green)


def capped_command(args, cwd, log, *, seconds, cap, env=ENV_BUILD):
    need(0 < seconds <= 180 and 0 < cap <= 2 * 1024**2,
         "counter_command_budget")
    return command(
        ["/usr/bin/prlimit", f"--as={AS_LIMIT}", f"--cpu={seconds}", "--", *args],
        cwd, log, seconds=seconds, cap=cap, env=env,
    )


def compiler_args(source, build, libdir, binary, variant):
    need(variant in ("narrow", "wide"), "counter_variant")
    args = ["/usr/bin/gcc", "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror"]
    if variant == "wide":
        args.append("-DXML_UNICODE")
    return args + ["-I" + str(build), "-I" + str(source / "lib"), str(ORACLE),
                   "-o", str(binary), "-L" + str(libdir),
                   "-Wl,--disable-new-dtags", "-Wl,-rpath," + str(libdir),
                   "-Wl,-z,now", "-lexpat", "-ldl"]


def build_variant(source, work, output, variant):
    need(variant in ("narrow", "wide"), "counter_variant")
    build = work / variant
    build.mkdir(mode=0o700)
    env = ENV_BUILD | ({"CPPFLAGS": "-DXML_UNICODE"} if variant == "wide" else {})
    capped_command(
        ["/bin/sh", str(source / "configure"), "--disable-static", "--enable-shared",
         "--disable-maintainer-mode", "--without-xmlwf"],
        build, output / (variant + "-configure"), seconds=120, cap=2 * 1024**2,
        env=env,
    )
    config = read(build / "expat_config.h", 65536)
    need(re.search(rb"(?m)^#define XML_GE 1\s*$", config) is not None,
         "counter_xml_ge_disabled")
    capped_command(
        ["/usr/bin/make", "-j1", "-C", str(build / "lib")],
        build, output / (variant + "-make"), seconds=180, cap=2 * 1024**2,
        env=env,
    )
    libdir = build / "lib/.libs"
    library = (libdir / "libexpat.so.1").resolve(strict=True)
    need(library.is_relative_to(libdir.resolve(strict=True)),
         "counter_library_escape")
    library_hash = sha(read(library, 8 * 1024**2))
    binary = work / ("counter-" + variant)
    capped_command(compiler_args(source, build, libdir, binary, variant),
                   work, output / (variant + "-compile"),
                   seconds=60, cap=2 * 1024**2)
    executable = binary.lstat()
    need(stat.S_ISREG(executable.st_mode) and executable.st_uid == os.getuid()
         and not binary.is_symlink() and executable.st_size <= 2 * 1024**2,
         "counter_binary_identity")
    return {"variant": variant, "binary": binary, "binary_sha256": sha(read(binary, 2 * 1024**2)),
            "library": library, "library_sha256": library_hash,
            "libdir": libdir}


def parse_loader_path(raw, soname="libexpat.so.1"):
    need(type(raw) is bytes and len(raw) <= 8192, "counter_loader_output")
    need(soname in {"libexpat.so.1", "libexpatw.so.1"},
         "counter_loader_expected_soname")
    matches = re.findall(rb"(?m)^[ \t]*(libexpatw?\.so\.1) => ([^\r\n]+)$", raw)
    need(len(matches) == 1 and matches[0][0] == soname.encode(),
         "counter_loader_library_count")
    selected = re.fullmatch(rb"(/[A-Za-z0-9._/-]+) \(0x[0-9a-fA-F]+\)",
                            matches[0][1].strip())
    need(selected is not None, "counter_loader_library_path")
    return selected[1].decode("ascii")


def require_loader_path(raw, expected):
    basename = Path(expected).name
    sonames = {"libexpat.so.1.13.1": "libexpat.so.1",
               "libexpatw.so.1.13.1": "libexpatw.so.1"}
    need(basename in sonames, "counter_loader_expected_library")
    selected = Path(parse_loader_path(raw, sonames[basename])).resolve(strict=True)
    need(selected == expected.resolve(strict=True), "counter_loader_wrong_library")
    return selected


def semantic_divergence(result):
    need(result.reason == "nonzero_exit" and result.owned_child_reaped
         and result.drains_complete,
         "counter_process_incomplete")
    need(result.returncode == 1 and result.stdout == b"",
         "counter_exit_or_stdout")
    match = SEMANTIC.fullmatch(result.stderr)
    need(match is not None, "counter_nonsemantic_failure")
    return {"case": match.group(1).decode("ascii"),
            "difference": match.group(2).decode("ascii")}


def execute_variant(row, work, output):
    variant = row["variant"]
    listing = capped_command(
        [str(LOADER), "--list", str(row["binary"])], work,
        output / (variant + "-loader"), seconds=5, cap=8192, env=ENV,
    )
    require_loader_path(listing, row["library"])
    need(sha(read(row["library"], 8 * 1024**2)) == row["library_sha256"]
         and sha(read(row["binary"], 2 * 1024**2)) == row["binary_sha256"],
         "counter_artifact_changed")
    result = bounded_io.run_capped(
        ["/usr/bin/prlimit", "--as=268435456", "--cpu=5", "--", str(row["binary"])],
        cwd=str(work), env=ENV, timeout=10, work_timeout=5,
        stdout_cap=4096, stderr_cap=4096, total_cap=8192, owned_session=True,
    )
    need(sha(read(row["library"], 8 * 1024**2)) == row["library_sha256"]
         and sha(read(row["binary"], 2 * 1024**2)) == row["binary_sha256"],
         "counter_artifact_changed")
    return result


def run_variant(row, work, output):
    result = execute_variant(row, work, output)
    difference = semantic_divergence(result)
    return {"variant": row["variant"], "case": difference["case"],
            "difference": difference["difference"],
            "oracle_stderr": result.stderr.decode("ascii").rstrip("\n"),
            "binary_sha256": row["binary_sha256"],
            "library_path": str(row["library"]),
            "library_sha256": row["library_sha256"],
            "process": result.facts()}


GREEN_EXPECTED = {
    "wellformed": {"status": "ok", "error": "none", "text": "abZcdefZg"},
    "malformed": {"status": "error", "error": "unclosed_cdata_section",
                  "text": "abZ"},
}


def green_success(result):
    need(result.reason is None and result.returncode == 0
         and result.owned_child_reaped and result.drains_complete,
         "counter_green_process_incomplete")
    need(result.stderr == b"" and len(result.stdout) <= 4096
         and result.stdout.endswith(b"\n")
         and result.stdout.count(b"\n") == 1,
         "counter_green_output_shape")

    def unique_object(pairs):
        need(len(pairs) == len({key for key, _ in pairs}),
             "counter_green_duplicate_key")
        return dict(pairs)

    facts = json.loads(result.stdout, object_pairs_hook=unique_object)
    need(type(facts) is dict and set(facts) == {"wellformed", "malformed", "library"}
         and all(facts[name] == expected for name, expected in GREEN_EXPECTED.items())
         and type(facts["library"]) is str
         and re.fullmatch(r"/[A-Za-z0-9._/-]{1,383}", facts["library"]),
         "counter_green_semantics")
    return facts


def run_green_variant(row, work, output):
    result = execute_variant(row, work, output)
    facts = green_success(result)
    selected = Path(facts["library"]).resolve(strict=True)
    need(selected == row["library"].resolve(strict=True),
         "counter_green_loaded_library")
    return {"variant": row["variant"], "cases": GREEN_EXPECTED,
            "binary_sha256": row["binary_sha256"],
            "library_path": str(row["library"]),
            "library_sha256": row["library_sha256"],
            "oracle_library_path": facts["library"], "process": result.facts()}


def private_directory(path):
    need(not path.is_symlink(), "counter_private_symlink")
    if not path.exists():
        path.mkdir(mode=0o700)
    info = path.lstat()
    need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
         and stat.S_IMODE(info.st_mode) == 0o700 and not any(path.iterdir()),
         "counter_private_directory")


def main(materials, output, workspace):
    materials = Path(materials).resolve(strict=True)
    raw_output, raw_work = Path(output).absolute(), Path(workspace).absolute()
    output, work = raw_output.resolve(strict=False), raw_work.resolve(strict=False)
    need(os.name == "posix" and output != work and output not in work.parents
         and work not in output.parents
         and output == raw_output and work == raw_work
         and all(re.fullmatch(r"/[A-Za-z0-9._/-]+", str(path))
                 for path in (output, work)),
         "counter_private_paths")
    private_directory(output)
    private_directory(work)
    need(output.stat().st_dev != work.stat().st_dev,
         "counter_output_work_not_separate")
    scratch = work / "diagnostics"
    scratch.mkdir(mode=0o700)
    oracle_hash = sha(read(ORACLE, 65536))
    red_source, red_pins = prepare_source(materials, work, scratch)
    green_source = work / "green-source"
    pair = make_green_source(red_source, green_source)
    green_pins = require_source_pins(green_source, GREEN_PINS)
    need(require_source_pins(red_source) == red_pins, "counter_red_source_changed")
    builds = {}
    for phase, source in (("red", red_source), ("green", green_source)):
        build_work, logs = work / (phase + "-build"), scratch / phase
        build_work.mkdir(mode=0o700)
        logs.mkdir(mode=0o700)
        builds[phase] = {
            variant: build_variant(source, build_work, logs, variant)
            for variant in ("narrow", "wide")
        }
        need(builds[phase]["narrow"]["library_sha256"]
             != builds[phase]["wide"]["library_sha256"],
             "counter_library_variants_equal")
    for variant in ("narrow", "wide"):
        need(builds["red"][variant]["library_sha256"]
             != builds["green"][variant]["library_sha256"],
             "counter_red_green_library_equal")
    need(closed_pair(red_source, green_source) == pair,
         "counter_pair_changed_after_build")
    rows = [run_variant(builds["red"][variant], work / "red-build", scratch / "red")
            for variant in ("narrow", "wide")]
    green_rows = [run_green_variant(builds["green"][variant],
                                    work / "green-build", scratch / "green")
                  for variant in ("narrow", "wide")]
    need(require_source_pins(red_source) == red_pins
         and require_source_pins(green_source, GREEN_PINS) == green_pins
         and closed_pair(red_source, green_source) == pair,
         "counter_pair_changed_after_run")
    need(sha(read(ORACLE, 65536)) == oracle_hash, "counter_oracle_changed")
    receipt = {"schema": SCHEMA, "source_sha256": red_pins,
               "green_source_sha256": green_pins, "source_pair": pair,
               "omitted_patch": recent.PATCH_STEPS[2]["name"],
               "red_omitted_patch": recent.PATCH_STEPS[2]["name"],
               "green_applied_patch_sha256": GREEN_STEP["sha256"],
               "applied_patch_sha256": {
                   **source_audit.PATCHES,
                   **{step["name"]: step["sha256"] for step in recent.PATCH_STEPS[:2]},
                   utf16_boundary_candidate.PATCH: utf16_boundary_candidate.PATCH_SHA256,
                   short_read_candidate.PATCH_NAME: short_read_candidate.PATCH_SHA256,
               },
               "authenticated_materials": True,
               "oracle_sha256": oracle_hash,
               "observations": rows, "green_observations": green_rows,
               "diagnostic_only": True,
               "product_qualified": False, "advisory_admitted": False}
    record(output / "COUNTER-141596.json", receipt)
    return receipt


if __name__ == "__main__":
    need(len(sys.argv) == 4, "usage_materials_new_output_new_workspace")
    main(*sys.argv[1:])
