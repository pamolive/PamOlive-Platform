"""Disposable differential build witness for two patched Expat C sources.

Run only after the clean independent packages have been exported.  The marked
build stays in a private tmpfs and produces bounded diagnostic DATA, never a
package for the product image.  This observes compilation, not a CVE fix or
source-to-binary authority.
"""

import hashlib
import io
import json
import lzma
import os
import re
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tarfile
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import ENV, command, need, read, record, sha, write_new  # noqa: E402
from new_advisory_candidate import FILE_PINS  # noqa: E402
from short_read_candidate import LOCAL_VERSION  # noqa: E402
from utf16_boundary_candidate import POST_SHA256  # noqa: E402

SOURCES = {
    "xmlparse": ("expat/lib/xmlparse.c", FILE_PINS["expat/lib/xmlparse.c"]["post_sha256"]),
    "xmltok": ("expat/lib/xmltok.c", POST_SHA256),
}
LIBRARIES = ("libexpat.so.1.13.1", "libexpatw.so.1.13.1")
PACKAGE = f"libexpat1_{LOCAL_VERSION}_amd64.deb"
MARKED_EXPORT = "causal-marked-DO-NOT-INSTALL.data"
MAX_MARKED_EXPORT = 1024**2
MAX_TAR = 8 * 1024**2
MAX_ELF = 2 * 1024**2
MAX_PACKAGE = 32 * 1024**2
ELF_EXPORTS = {
    "libexpat.so.1.13.1": "causal-libexpat.so",
    "libexpatw.so.1.13.1": "causal-libexpatw.so",
}
BRANCHES = {
    "refs/heads/agent/expat4-linux-qualification",
    "refs/heads/agent/expat-139881-backport",
    "refs/heads/agent/expat-sealed-context",
    "refs/heads/agent/expat-deb-attestation",
}
DISPATCH_ONLY = {"refs/heads/main", "refs/heads/agent/expat-causal-proof-20261209"}


def identity(environment):
    """Reject a probe outside the dedicated independent CI job."""
    revision = environment.get("GITHUB_SHA", "")
    run_id = environment.get("GITHUB_RUN_ID", "")
    attempt = environment.get("GITHUB_RUN_ATTEMPT", "")
    ref = environment.get("GITHUB_REF")
    event = environment.get("GITHUB_EVENT_NAME")
    need(re.fullmatch(r"[a-f0-9]{40}", revision) is not None
         and re.fullmatch(r"[1-9][0-9]{0,19}", run_id) is not None
         and re.fullmatch(r"[1-9][0-9]{0,2}", attempt) is not None
         and environment.get("GITHUB_REPOSITORY") == "pamolive/PamOlive-Platform"
         and environment.get("GITHUB_JOB") == "expat4-independent"
         and ((ref in BRANCHES and event in ("push", "workflow_dispatch"))
              or (ref in DISPATCH_ONLY and event == "workflow_dispatch")),
         "causal_probe_ci_identity")
    return revision, run_id, attempt


def marker(name, revision, run_id, attempt):
    need(name in SOURCES, "causal_probe_source")
    suffix = hashlib.sha256(
        f"pamolive-expat-causal-v1:{name}:{revision}:{run_id}:{attempt}".encode()
    ).hexdigest()[:32]
    return f"PAMOLIVE_EXPAT_CAUSAL_{name.upper()}_{suffix}".encode("ascii")


def instrument(raw, *, name, expected_sha, token):
    """Require the final reviewed postimage before changing a disposable copy."""
    need(type(raw) is bytes and sha(raw) == expected_sha and raw.endswith(b"\n")
         and type(token) is bytes and re.fullmatch(
             rb"PAMOLIVE_EXPAT_CAUSAL_(XMLPARSE|XMLTOK)_[0-9a-f]{32}", token
         ) is not None and token not in raw, "causal_probe_source_postimage")
    symbol = f"pamolive_expat_causal_{name}"
    declaration = (
        f'\n__attribute__((used,retain,visibility("default")))\n'
        f'const char {symbol}[] = "{token.decode("ascii")}";\n'
    ).encode("ascii")
    return raw + declaration


def tar_libraries(raw):
    """Select exactly two regular ELF objects from bounded tar bytes."""
    need(type(raw) is bytes and 0 < len(raw) <= MAX_TAR, "causal_probe_tar_budget")
    found = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
            members = archive.getmembers()
            need(0 < len(members) <= 128, "causal_probe_tar_members")
            for item in members:
                name = item.name.removeprefix("./")
                if name in {f"usr/lib/x86_64-linux-gnu/{lib}" for lib in LIBRARIES}:
                    need(name not in found and item.isfile()
                         and 0 < item.size <= MAX_ELF, "causal_probe_elf_member")
                    data = archive.extractfile(item).read(MAX_ELF + 1)
                    need(len(data) == item.size and data.startswith(b"\x7fELF"),
                         "causal_probe_elf_bytes")
                    found[name] = data
    except tarfile.TarError as error:
        raise ValueError("causal_probe_tar_invalid") from error
    need(len(found) == len(LIBRARIES), "causal_probe_elf_closure")
    return {lib: found[f"usr/lib/x86_64-linux-gnu/{lib}"] for lib in LIBRARIES}


def package_payload_bytes(body):
    """Pure bounded ar/xz path used by the independent artifact comparator."""
    need(type(body) is bytes and 0 < len(body) <= MAX_PACKAGE
         and body.startswith(b"!<arch>\n"), "causal_probe_package_header")
    position = 8
    members = {}
    for expected in ("debian-binary", "control.tar.xz", "data.tar.xz"):
        need(position + 60 <= len(body), "causal_probe_ar_truncated")
        header = body[position:position + 60]
        name = header[:16].decode("ascii").strip().removesuffix("/")
        size = header[48:58].decode("ascii").strip()
        need(header[58:] == b"`\n" and name == expected
             and re.fullmatch(r"[0-9]+", size) is not None,
             "causal_probe_ar_header")
        end = position + 60 + int(size)
        need(end <= len(body) and int(size) <= MAX_PACKAGE,
             "causal_probe_ar_budget")
        members[name] = body[position + 60:end]
        position = end
        if int(size) % 2:
            need(position < len(body) and body[position:position + 1] == b"\n",
                 "causal_probe_ar_padding")
            position += 1
    need(position == len(body) and members["debian-binary"] == b"2.0\n",
         "causal_probe_ar_closure")
    try:
        decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ,
                                        memlimit=64 * 1024**2)
        raw = decoder.decompress(members["data.tar.xz"], max_length=MAX_TAR + 1)
    except lzma.LZMAError as error:
        raise ValueError("causal_probe_xz_invalid") from error
    need(len(raw) <= MAX_TAR and decoder.eof and not decoder.unused_data,
         "causal_probe_xz_budget")
    return tar_libraries(raw)


def file_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns)


def sealed_package_fd(body):
    """Freeze the verified .deb bytes before giving them to dpkg-deb."""
    need(os.name == "posix" and hasattr(os, "memfd_create"),
         "causal_probe_memfd_required")
    import fcntl  # Linux only; keep pure Windows fixture imports possible.

    descriptor = os.memfd_create(
        "pamolive-expat-causal-deb", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
    )
    try:
        position = 0
        while position < len(body):
            written = os.write(descriptor, body[position:])
            need(written > 0, "causal_probe_memfd_write")
            position += written
        seals = (fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK
                 | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE)
        fcntl.fcntl(descriptor, fcntl.F_ADD_SEALS, seals)
        need(fcntl.fcntl(descriptor, fcntl.F_GET_SEALS) == seals
             and os.fstat(descriptor).st_size == len(body),
             "causal_probe_memfd_seals")
        os.lseek(descriptor, 0, os.SEEK_SET)
        need(os.read(descriptor, MAX_PACKAGE + 1) == body,
             "causal_probe_memfd_bytes")
        os.lseek(descriptor, 0, os.SEEK_SET)
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def dpkg_tar(descriptor, *, seconds=45, cleanup_seconds=5):
    """Drain at most MAX_TAR+1 bytes with a real wall-clock deadline."""
    need(type(seconds) in (int, float) and 0 < seconds <= 45,
         "causal_probe_dpkg_deadline")
    need(type(cleanup_seconds) in (int, float)
         and 0 < cleanup_seconds <= 5, "causal_probe_cleanup_deadline")
    process = subprocess.Popen(
        ["/usr/bin/dpkg-deb", "--fsys-tarfile", f"/proc/self/fd/{descriptor}"],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        pass_fds=(descriptor,), start_new_session=True,
    )
    result = {}

    def drain():
        try:
            result["raw"] = process.stdout.read(MAX_TAR + 1)
        except BaseException as error:
            result["error"] = error

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    try:
        reader.join(seconds)
        need(not reader.is_alive(), "causal_probe_dpkg_timeout")
        need("error" not in result and type(result.get("raw")) is bytes,
             "causal_probe_dpkg_read")
        raw = result["raw"]
        need(len(raw) <= MAX_TAR, "causal_probe_tar_budget")
        need(process.wait(timeout=cleanup_seconds) == 0, "causal_probe_dpkg_deb")
        return raw
    finally:
        if process.poll() is None or reader.is_alive():
            if os.name == "posix" and hasattr(process, "pid"):
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            else:
                process.kill()
            try:
                process.wait(timeout=cleanup_seconds)
            except subprocess.TimeoutExpired:
                pass
        reader.join(cleanup_seconds)
        # A descendant outside our process group could still hold the pipe.
        # Closing a BufferedReader while its daemon reader is in read() may
        # wait on its internal lock and defeat this deadline.  Failure stays
        # closed; the enclosing Docker timeout remains the final boundary.
        if not reader.is_alive():
            process.stdout.close()


def payload(package_path, expected_raw):
    """Give dpkg-deb immutable, sealed bytes copied from the verified .deb."""
    package_path = Path(package_path)
    before = package_path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
         "causal_probe_package_type")
    body = read(package_path, MAX_PACKAGE)
    need(body.startswith(b"!<arch>\n"), "causal_probe_package_header")
    need(body == expected_raw and file_identity(package_path.lstat())
         == file_identity(before), "causal_probe_package_changed")
    descriptor = sealed_package_fd(body)
    try:
        raw = dpkg_tar(descriptor)
        os.lseek(descriptor, 0, os.SEEK_SET)
        need(file_identity(package_path.lstat()) == file_identity(before)
             and read(package_path, MAX_PACKAGE) == body
             and os.read(descriptor, MAX_PACKAGE + 1) == body,
             "causal_probe_package_changed")
    finally:
        os.close(descriptor)
    return tar_libraries(raw)


def marked_elf_symbols(raw, tokens):
    """Locate both exact global markers in a file-backed PT_LOAD segment."""
    need(type(raw) is bytes and 64 <= len(raw) <= MAX_ELF
         and raw[:4] == b"\x7fELF" and raw[4:7] == b"\x02\x01\x01",
         "causal_probe_elf_format")
    (_, elf_type, machine, version, _, phoff, shoff, _, ehsize,
     phentsize, phnum, shentsize, shnum, _) = struct.unpack_from(
         "<16sHHIQQQIHHHHHH", raw, 0
     )
    need(elf_type == 3 and machine == 62 and version == 1 and ehsize == 64
         and phentsize == 56 and 0 < phnum <= 128
         and shentsize == 64 and 0 < shnum <= 256
         and phoff + phnum * phentsize <= len(raw)
         and shoff + shnum * shentsize <= len(raw),
         "causal_probe_elf_tables")
    loads = []
    dynamics = []
    for index in range(phnum):
        program = struct.unpack_from("<IIQQQQQQ", raw, phoff + index * phentsize)
        kind, flags, offset, address, _, filesz, memsz, _ = program
        if kind == 1:
            need(offset + filesz <= len(raw) and filesz <= memsz,
                 "causal_probe_load_bounds")
            loads.append((flags, offset, address, filesz))
        elif kind == 2:
            need(offset + filesz <= len(raw) and 0 < filesz <= 4096
                 and filesz % 16 == 0, "causal_probe_dynamic_bounds")
            dynamics.append((offset, address, filesz))
    need(loads, "causal_probe_no_load")
    def loaded(address, offset, size):
        return any((flags & 4 and base <= address
                    and address + size <= base + filesz
                    and file_offset + address - base == offset)
                   for flags, file_offset, base, filesz in loads)

    need(len(dynamics) == 1 and loaded(dynamics[0][1], dynamics[0][0],
                                       dynamics[0][2]),
         "causal_probe_dynamic_not_loaded")
    dynamic_offset, _, dynamic_size = dynamics[0]
    dynamic_tags = {}
    for index in range(dynamic_size // 16):
        tag, value = struct.unpack_from("<qQ", raw, dynamic_offset + index * 16)
        if tag == 0:
            break
        if tag in (5, 6, 10, 11):
            need(tag not in dynamic_tags, "causal_probe_dynamic_duplicate")
            dynamic_tags[tag] = value
    need(set(dynamic_tags) == {5, 6, 10, 11}
         and dynamic_tags[11] == 24, "causal_probe_dynamic_symbols")
    sections = [struct.unpack_from("<IIQQQQIIQQ", raw, shoff + index * shentsize)
                for index in range(shnum)]
    expected = {f"pamolive_expat_causal_{name}".encode(): token
                for name, token in tokens.items()}
    need(set(tokens) == set(SOURCES), "causal_probe_marker_closure")
    found = set()
    for section in sections:
        _, kind, flags, address, offset, size, link, _, _, entry_size = section
        if kind != 11:  # SHT_DYNSYM, not an unlinked debug symbol table.
            continue
        need(entry_size == 24 and size % entry_size == 0
             and offset + size <= len(raw) and link < shnum
             and flags & 2 and loaded(address, offset, size)
             and address == dynamic_tags[6],
             "causal_probe_dynsym_bounds")
        strings = sections[link]
        need(strings[1] == 3 and strings[2] & 2
             and strings[4] + strings[5] <= len(raw)
             and loaded(strings[3], strings[4], strings[5])
             and strings[3] == dynamic_tags[5]
             and strings[5] == dynamic_tags[10],
             "causal_probe_dynstr_bounds")
        table = raw[strings[4]:strings[4] + strings[5]]
        for index in range(size // entry_size):
            name_offset, info, _, target, value, length = struct.unpack_from(
                "<IBBHQQ", raw, offset + index * entry_size
            )
            if name_offset >= len(table):
                continue
            end = table.find(b"\0", name_offset)
            if end < 0:
                continue
            name = table[name_offset:end]
            if name not in expected:
                continue
            token = expected[name]
            need(name not in found and info >> 4 == 1 and info & 15 == 1
                 and 0 < target < shnum and length == len(token) + 1,
                 "causal_probe_marker_symbol")
            destination = sections[target]
            _, section_kind, flags, address, file_offset, section_size, *_ = destination
            need(section_kind == 1 and flags & 2 and address <= value
                 and value + length <= address + section_size
                 and file_offset + section_size <= len(raw),
                 "causal_probe_marker_section")
            in_section = file_offset + value - address
            need(raw[in_section:in_section + length] == token + b"\0",
                 "causal_probe_marker_bytes")
            need(loaded(value, in_section, length),
                 "causal_probe_marker_not_loaded")
            found.add(name)
    need(found == set(expected), "causal_probe_marker_missing")
    return True


def check_differential(clean, marked, tokens):
    """A metadata-only change or a substituted clean package cannot pass."""
    need(set(clean) == set(marked) == set(LIBRARIES)
         and set(tokens) == set(SOURCES), "causal_probe_closure")
    for lib in LIBRARIES:
        original, changed = clean[lib], marked[lib]
        need(sha(original) != sha(changed), "causal_probe_elf_unchanged")
        for token in tokens.values():
            need(token not in original, "causal_probe_marker_in_clean_elf")
        marked_elf_symbols(changed, tokens)
    return True


def probe(output, export, environment):
    revision, run_id, attempt = identity(environment)
    output = Path(output)
    export = Path(export)
    need(str(output) == "/expat-packages" and output.is_dir()
         and output.resolve() == output and output.is_mount(),
         "causal_probe_private_mount")
    mount = output.stat()
    need(stat.S_ISDIR(mount.st_mode) and not output.is_symlink()
         and export == Path("/independent/causal-probe.json")
         and not export.exists() and not export.is_symlink(),
         "causal_probe_output_scope")
    source = output / "work/expat-2.10.0"
    clean_package = output / "runtime" / PACKAGE
    original_package = read(clean_package, MAX_PACKAGE)
    rebuild = json.loads(read(output / "SOURCE-REBUILD.json", 256 * 1024))
    need(rebuild.get("schema") == "pamolive.expat-source-rebuild/4"
         and type(rebuild.get("packages")) is list
         and sum(row.get("package") == "libexpat1"
                 and row.get("sha256") == sha(original_package)
                 and row.get("bytes") == len(original_package)
                 for row in rebuild["packages"] if type(row) is dict) == 1,
         "causal_probe_clean_package_receipt")
    clean_payload = payload(clean_package, original_package)
    clean_export = read("/independent/packages.tar", 1024**2)
    before = {}
    for name, (relative, expected_sha) in SOURCES.items():
        raw = read(source / relative, 1024**2)
        need(sha(raw) == expected_sha, "causal_probe_source_postimage")
        before[name] = raw
    scratch = output / "causal-probe-only"
    need(not scratch.exists() and not scratch.is_symlink(), "causal_probe_scratch_exists")
    scratch.mkdir(mode=0o700)
    try:
        clone = scratch / "expat-2.10.0"
        shutil.copytree(source, clone, symlinks=True)
        tokens = {name: marker(name, revision, run_id, attempt) for name in SOURCES}
        for name, (relative, expected_sha) in SOURCES.items():
            candidate = clone / relative
            need(not candidate.is_symlink() and candidate.is_file(),
                 "causal_probe_source_type")
            need(read(candidate, 1024**2) == before[name],
                 "causal_probe_clone_mismatch")
            candidate.write_bytes(instrument(before[name], name=name,
                                             expected_sha=expected_sha,
                                             token=tokens[name]))
        command(["/usr/bin/dpkg-buildpackage", "-us", "-uc", "-b", "-aamd64"],
                clone, output / "causal-build-log", seconds=900, cap=8 * 1024**2,
                env=ENV | {"DEB_BUILD_PROFILES": "noudeb"})
        changed_package = scratch / PACKAGE
        changed = read(changed_package, MAX_PACKAGE)
        need(len(changed) <= MAX_MARKED_EXPORT,
             "causal_probe_marked_export_budget")
        need(sha(changed) != sha(original_package), "causal_probe_package_unchanged")
        changed_payload = payload(changed_package, changed)
        check_differential(clean_payload, changed_payload, tokens)
        need(read(clean_package, MAX_PACKAGE) == original_package
             and read("/independent/packages.tar", 1024**2) == clean_export,
             "causal_probe_clean_export_changed")
        write_new(export.parent / MARKED_EXPORT, changed)
        for lib, filename in ELF_EXPORTS.items():
            write_new(export.parent / filename, changed_payload[lib])
        receipt = {
            "schema": "pamolive.expat-causal-differential/1",
            "revision": revision, "run_id": int(run_id),
            "run_attempt": int(attempt),
            "source_post_sha256": {name: expected for name, (_, expected) in SOURCES.items()},
            "marker_sha256": {name: sha(token) for name, token in tokens.items()},
            "clean_package_sha256": sha(original_package),
            "marked_package_sha256": sha(changed),
            "clean_elf_sha256": {name: sha(body) for name, body in clean_payload.items()},
            "marked_elf_sha256": {name: sha(body) for name, body in changed_payload.items()},
            "clean_export_sha256": sha(clean_export),
            "source_files_compiled_observed": True,
            "source_to_binary_proved": False,
            "product_qualified": False,
            "authorizes_exception": False,
            "publication_authorized": False,
        }
        record(export, receipt)
        return receipt
    finally:
        shutil.rmtree(scratch)


if __name__ == "__main__":
    need(len(sys.argv) == 3, "causal_probe_usage")
    probe(sys.argv[1], sys.argv[2], os.environ)
