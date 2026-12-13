"""Private Debian red/green witness for Expat #1545; never an admission.

Each role runs in a separate disposable container with the production source
and package build paths.  Only the green role exports public Debian packages;
the red role exports a bounded diagnostic receipt and no installable bytes.
"""

import hashlib
import itertools
import os
import re
import stat
import sys
from pathlib import Path

sys.path.insert(
    0,
    str(Path("/opt/expat4") if Path(__file__).resolve().parent == Path("/counter")
        else Path(__file__).resolve().parent.parent / "expat-remediation"),
)
sys.path.insert(0, str(Path(__file__).resolve().parent))

import build_debian
import new_advisory_candidate as recent
import oracle_counter_141596 as counter
import short_read_candidate
import source_audit
import utf16_boundary_candidate
from authenticate import main as authenticate
from common import ENV, command, material, need, read, record, sha, write_new
from wide_test_port import package_pins

SCHEMA = "pamolive.expat-141596-debian-pair-role/1"
PACKAGE_ROOT = Path("/expat-packages")
LIB_DIR = Path("usr/lib/x86_64-linux-gnu")
PACKAGE_NAMES = ("libexpat1", "libexpat1-dev")
VARIANTS = {"narrow": "libexpat", "wide": "libexpatw"}
DEBIAN_TARGETS = {
    "expat/lib/entities.h": recent.PATCH_STEPS[2]["files"]["expat/lib/entities.h"],
    "expat/lib/xmlparse.c": recent.PATCH_STEPS[2]["files"]["expat/lib/xmlparse.c"],
    "expat/tests/misc_tests.c": recent.PATCH_STEPS[2]["files"]["expat/tests/misc_tests.c"],
}
MAX_SOURCE_FILE_BYTES = 128 * 1024**2
MAX_SOURCE_TOTAL_BYTES = 512 * 1024**2
MAX_SOURCE_NODES = 5000


def debian_tree_digest(root):
    """Close the full Debian source tree with explicit size, type and link bounds."""
    root = Path(root)
    need(not root.is_symlink() and stat.S_ISDIR(root.lstat().st_mode),
         "debian_pair_tree_root")
    root = root.resolve(strict=True)
    rows = {}
    stack = [root]
    total = 0
    nodes = 0
    while stack:
        directory = stack.pop()
        with os.scandir(directory) as entries:
            children = [Path(entry.path) for entry in
                        itertools.islice(entries, MAX_SOURCE_NODES + 1)]
        need(len(children) <= MAX_SOURCE_NODES,
             "debian_pair_tree_count")
        for path in sorted(children):
            nodes += 1
            name = path.relative_to(root).as_posix()
            need(name not in rows and len(name) <= 1024
                 and nodes <= MAX_SOURCE_NODES,
                 "debian_pair_tree_count")
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                target = os.readlink(path)
                need(len(target) <= 4096
                     and path.resolve(strict=True).is_relative_to(root),
                     "debian_pair_tree_link_escape")
                rows[name] = "link:" + target
            elif stat.S_ISDIR(info.st_mode):
                stack.append(path)
            elif stat.S_ISREG(info.st_mode):
                need(info.st_size <= MAX_SOURCE_FILE_BYTES,
                     "debian_pair_tree_file_budget")
                total += info.st_size
                need(total <= MAX_SOURCE_TOTAL_BYTES,
                     "debian_pair_tree_total_budget")
                digest = hashlib.sha256()
                # The actual build is POSIX; fallback flags keep pure tests portable.
                flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
                fd = os.open(path, flags)
                with os.fdopen(fd, "rb") as stream:
                    opened = os.fstat(stream.fileno())
                    need((opened.st_dev, opened.st_ino, opened.st_size) ==
                         (info.st_dev, info.st_ino, info.st_size),
                         "debian_pair_tree_file_changed")
                    read_bytes = 0
                    while chunk := stream.read(1024**2):
                        read_bytes += len(chunk)
                        need(read_bytes <= info.st_size,
                             "debian_pair_tree_file_changed")
                        digest.update(chunk)
                    closed = os.fstat(stream.fileno())
                    need(read_bytes == info.st_size and
                         (closed.st_dev, closed.st_ino, closed.st_size,
                          closed.st_mtime_ns) ==
                         (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns),
                         "debian_pair_tree_file_changed")
                rows[name] = "file:" + digest.hexdigest()
            else:
                need(False, "debian_pair_tree_type")
    need(100 <= len(rows) <= MAX_SOURCE_NODES,
         "debian_pair_tree_count")
    return dict(sorted(rows.items()))


def private_output(path):
    raw = Path(path).absolute()
    need(raw == raw.resolve(strict=False) and not raw.is_symlink()
         and re.fullmatch(r"/[A-Za-z0-9._/-]+", str(raw)),
         "debian_pair_output_path")
    info = raw.lstat()
    need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
         and stat.S_IMODE(info.st_mode) == 0o700 and not any(raw.iterdir()),
         "debian_pair_output_private_empty")
    need(info.st_dev != PACKAGE_ROOT.stat().st_dev,
         "debian_pair_output_separate_from_private_build")
    return raw


def recent_without_target(source):
    """Apply #1537 and #1535 with the maintained step pins, never #1545."""
    steps = recent.PATCH_STEPS[:2]
    names = {name for step in steps for name in step["files"]}
    need(names == {"expat/lib/xmlparse.c", "expat/tests/basic_tests.c"},
         "debian_pair_prior_recent_closure")
    before = {name: read(source / name, 1024**2) for name in names}
    patches = {step["name"]: read(source_audit.HERE / step["name"], 16384)
               for step in steps}
    result = source_audit.transform_pinned_sequence(before, patches, steps)
    for name, body in result.items():
        path = source / name
        need(read(path, 1024**2) == before[name],
             "debian_pair_prior_recent_changed")
        need(path.write_bytes(body) == len(body)
             and read(path, 1024**2) == body,
             "debian_pair_prior_recent_postimage")


def source_pins(source, role):
    need(role in ("red", "green"), "debian_pair_role")
    pins = counter.SOURCE_PINS if role == "red" else counter.GREEN_PINS
    observed = counter.require_source_pins(source / "expat", pins)
    for name, pair in DEBIAN_TARGETS.items():
        expected = pair["pre_sha256" if role == "red" else "post_sha256"]
        need(sha(read(source / name, 1024**2)) == expected,
             "debian_pair_target_pin")
    return observed


def prepare_source(materials, root, role):
    """Mirror build_debian.main through its shared package build boundary."""
    authenticate(materials, root / "authentication")
    work = root / "work"
    work.mkdir(mode=0o700)
    for name in ("expat-2.10.0-1.dsc", "expat_2.10.0.orig.tar.gz",
                 "expat_2.10.0-1.debian.tar.xz"):
        destination = "expat_2.10.0-1.dsc" if name.endswith(".dsc") else name
        write_new(work / destination, material(materials, name))
    source = work / "expat-2.10.0"
    command(["/usr/bin/dpkg-source", "--no-check", "-x",
             "expat_2.10.0-1.dsc", source.name],
            work, root / "extract", seconds=60)
    command(["/usr/bin/dpkg-checkbuilddeps"], source, root / "builddeps",
            env=ENV | {"DEB_BUILD_PROFILES": "noudeb"})
    source_audit.apply_backports(source, root / "LOCAL-BACKPORTS.json",
                                 debian=True)
    if role == "green":
        recent.apply_backports(source, root / "NEW-ADVISORY-BACKPORTS.json",
                               debian=True)
    else:
        recent_without_target(source)
    utf16_boundary_candidate.apply_backport(
        source, root / "UTF16-BOUNDARY-BACKPORT.json", debian=True
    )
    short_read_candidate.apply_backport(
        source, root / "SHORT-READ-BACKPORT.json", debian=True
    )
    build_debian.write_local_changelog(source)
    return source, work, source_pins(source, role)


def unpack_packages(work, root):
    installed = root / "installed"
    installed.mkdir(mode=0o700)
    for package in PACKAGE_NAMES:
        archive = work / f"{package}_{build_debian.VERSION}_amd64.deb"
        need(archive.is_file() and not archive.is_symlink(),
             "debian_pair_package_missing")
        command(["/usr/bin/dpkg-deb", "-x", str(archive), str(installed)],
                root, root / (package + "-extract"), seconds=60)
    header = installed / "usr/include/x86_64-linux-gnu/expat_config.h"
    need(b"#define XML_GE 1" in read(header, 65536),
         "debian_pair_ge_disabled")
    return installed


def library_row(installed, variant):
    need(variant in VARIANTS, "debian_pair_variant")
    prefix = VARIANTS[variant]
    directory = installed / LIB_DIR
    symlink = directory / (prefix + ".so.1")
    need(symlink.is_symlink(), "debian_pair_runtime_symlink")
    library = symlink.resolve(strict=True)
    need(library.is_relative_to(directory.resolve(strict=True))
         and library.name == prefix + ".so.1.13.1",
         "debian_pair_runtime_elf")
    build_link = directory / (prefix + ".so")
    need(build_link.is_symlink() and build_link.resolve(strict=True) == library,
         "debian_pair_sdk_link")
    return directory, library


def compiler_failure_diagnostic(log):
    """Return at most one sanitized KiB of public GCC stderr from private tmpfs."""
    path = Path(log) / "stderr"
    try:
        info = path.lstat()
        owner = os.getuid() if hasattr(os, "getuid") else info.st_uid
        need(stat.S_ISREG(info.st_mode) and info.st_uid == owner
             and info.st_size <= 2 * 1024**2 + 1,
             "debian_pair_gcc_stderr_budget")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as stream:
            opened = os.fstat(stream.fileno())
            need((opened.st_dev, opened.st_ino, opened.st_size) ==
                 (info.st_dev, info.st_ino, info.st_size),
                 "debian_pair_gcc_stderr_changed")
            stream.seek(max(0, info.st_size - 1024))
            raw = stream.read(1024)
        need(len(raw) <= 1024, "debian_pair_gcc_stderr_budget")
    except (OSError, ValueError):
        return "unavailable"
    printable = "".join(chr(byte) if 32 <= byte <= 126 else " " for byte in raw)
    return " ".join(printable.split()) or "empty"


def oracle_compile_args(installed, directory, binary, variant):
    need(variant in VARIANTS, "debian_pair_variant")
    args = ["/usr/bin/gcc", "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror"]
    if variant == "wide":
        args.append("-DXML_UNICODE")
    return args + ["-I" + str(installed / "usr/include"),
                   "-I" + str(installed / "usr/include/x86_64-linux-gnu"),
                   str(counter.ORACLE), "-o", str(binary), "-L" + str(directory),
                   "-Wl,--disable-new-dtags", "-Wl,-rpath," + str(directory),
                   "-Wl,-z,now", "-l" + VARIANTS[variant].removeprefix("lib"), "-ldl"]


def build_oracle(installed, root, variant):
    directory, library = library_row(installed, variant)
    binary = root / ("debian-oracle-" + variant)
    args = oracle_compile_args(installed, directory, binary, variant)
    log = root / (variant + "-compile")
    try:
        command(args, root, log, seconds=60,
                cap=2 * 1024**2, env=counter.ENV_BUILD)
    except Exception:
        print(f"debian_pair_gcc_failure variant={variant} "
              f"diagnostic={compiler_failure_diagnostic(log)}",
              file=sys.stderr, flush=True)
        # Keep this as the terminal stderr line: the host retains only a tail.
        raise SystemExit(1) from None
    info = binary.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
         and not binary.is_symlink() and info.st_size <= 2 * 1024**2,
         "debian_pair_oracle_identity")
    return {"variant": variant, "binary": binary,
            "binary_sha256": sha(read(binary, 2 * 1024**2)),
            "library": library, "library_sha256": sha(read(library, 8 * 1024**2)),
            "libdir": directory}


def build_role(materials, output, role):
    need(os.name == "posix" and role in ("red", "green"),
         "debian_pair_platform_or_role")
    materials = Path(materials).resolve(strict=True)
    need(b"VERSION_CODENAME=trixie\n" in read("/usr/lib/os-release", 32768),
         "debian_pair_trixie_only")
    root = build_debian.prepare_output(PACKAGE_ROOT, os.geteuid(),
                                       pre_mounted=True)
    output = private_output(output)
    oracle_hash = sha(read(counter.ORACLE, 65536))
    source, work, pins = prepare_source(materials, root, role)
    tree = debian_tree_digest(source)
    package_build_log = root / "build"
    build_debian.build_package(source, package_build_log)
    need(source_pins(source, role) == pins, "debian_pair_source_changed_in_build")
    packages = package_pins(work, build_debian.VERSION)
    installed = unpack_packages(work, root)
    rows = {variant: build_oracle(installed, root, variant) for variant in VARIANTS}
    need(rows["narrow"]["library_sha256"]
         != rows["wide"]["library_sha256"], "debian_pair_variants_equal")
    observations = []
    for variant, row in rows.items():
        logs = root / (role + "-" + variant)
        logs.mkdir(mode=0o700)
        if role == "red":
            observations.append(counter.run_variant(row, root, logs))
        else:
            observations.append(counter.run_green_variant(row, root, logs))
    need(source_pins(source, role) == pins
         and sha(read(counter.ORACLE, 65536)) == oracle_hash
         and package_pins(work, build_debian.VERSION) == packages,
         "debian_pair_artifact_changed")
    receipt = {"schema": SCHEMA, "role": role,
               "builder": "build_debian.build_package",
               "source_path": str(source), "source_tree": tree,
               "source_pins": pins, "patch_1545_sha256": recent.PATCH_STEPS[2]["sha256"],
               "patch_1545_applied": role == "green",
               "red_changelog_reuses_production_seven_patch_text": role == "red",
               "package_sha256": packages,
               "libraries": {v: {"path": str(row["library"]),
                                  "sha256": row["library_sha256"]}
                             for v, row in rows.items()},
               "oracle_sha256": oracle_hash, "observations": observations,
               "authenticated_materials": True,
               "diagnostic_only": True, "source_to_binary_proved": False,
               "product_qualified": False, "advisory_admitted": False,
               "publication_authorized": False}
    if role == "green":
        for package in PACKAGE_NAMES:
            name = f"{package}_{build_debian.VERSION}_amd64.deb"
            raw = read(work / name, 32 * 1024**2)
            need(sha(raw) == packages[package], "debian_pair_export_changed")
            write_new(output / name, raw, 0o644)
    record(output / (role + ".json"), receipt)
    return receipt


if __name__ == "__main__":
    need(len(sys.argv) == 4, "usage_materials_output_role")
    build_role(sys.argv[1], sys.argv[2], sys.argv[3])
