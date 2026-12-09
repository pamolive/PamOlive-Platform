"""Bounded, non-executing Expat Debian package to image byte binding.

This verifies package contents, not the authenticity of their build inputs or
the correctness of any CVE disposition.  The caller supplies package bytes
already captured from the exact image archive.
"""

import hashlib
import io
import lzma
import re
import tarfile
from pathlib import PurePosixPath

from deploy.qualify_image_scan import BoundedTarInfo

VERSION = "2.10.0-1+pamolive4"
ARCH = "amd64"
MAX_DEB = 1024**2
MAX_CONTROL_TAR = 256 * 1024
MAX_DATA_TAR = 4 * 1024**2
MAX_TAR_MEMBERS = 128
LIB_DIR = "/usr/lib/x86_64-linux-gnu/"
HEADERS = {
    "/usr/include/expat.h": "expat_header_sha256",
    "/usr/include/x86_64-linux-gnu/expat_config.h": "expat_config_sha256",
}
LIBRARIES = {
    "libexpat.so.1": "libexpat.so.1.13.1",
    "libexpatw.so.1": "libexpatw.so.1.13.1",
}
MODULES = {"pyexpat", "_elementtree"}


def require(value, code):
    if not value:
        raise ValueError(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def ar_members(raw):
    """Accept only the three Debian ar members, with no links or trailing data."""
    require(type(raw) is bytes and 0 < len(raw) <= MAX_DEB, "deb_budget")
    require(raw.startswith(b"!<arch>\n"), "deb_magic")
    position, found = 8, {}
    expected = ("debian-binary", "control.tar.xz", "data.tar.xz")
    for name in expected:
        require(position + 60 <= len(raw), "deb_ar_truncated")
        header = raw[position:position + 60]
        require(header[58:] == b"`\n", "deb_ar_header")
        try:
            observed = header[:16].decode("ascii").strip().removesuffix("/")
            size_field = header[48:58].decode("ascii").strip()
        except UnicodeDecodeError as error:
            raise ValueError("deb_ar_header") from error
        require(observed == name and re.fullmatch(r"[0-9]+", size_field),
                "deb_ar_member_closure")
        size = int(size_field)
        start, end = position + 60, position + 60 + size
        require(size <= MAX_DEB and end <= len(raw), "deb_ar_member_budget")
        found[name] = raw[start:end]
        position = end
        if size % 2:
            require(position < len(raw) and raw[position:position + 1] == b"\n",
                    "deb_ar_padding")
            position += 1
    require(position == len(raw) and found["debian-binary"] == b"2.0\n",
            "deb_ar_trailing_or_version")
    return found


def xz_bounded(raw, maximum):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_DEB, "deb_xz_budget")
    try:
        decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=64 * 1024**2)
        result = decoder.decompress(raw, max_length=maximum + 1)
    except lzma.LZMAError as error:
        raise ValueError("deb_xz_invalid") from error
    require(len(result) <= maximum and decoder.eof and not decoder.unused_data,
            "deb_xz_budget_or_trailing")
    return result


def tar_members(raw, maximum):
    """Read USTAR bytes only; never extract to disk or resolve a package link."""
    require(type(raw) is bytes and 1024 <= len(raw) <= maximum and len(raw) % 512 == 0,
            "deb_tar_budget")
    result, seen, position = {}, set(), 0
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:",
                          tarinfo=BoundedTarInfo) as archive:
            for member in archive:
                require(len(result) < MAX_TAR_MEMBERS and member.offset == position
                        and member.offset_data == position + 512,
                        "deb_tar_member_layout")
                header = raw[position:position + 512]
                require(header[257:265] in (b"ustar  \x00", b"ustar\x0000"),
                        "deb_tar_extension")
                name = member.name
                require(name == "." or name.startswith("./"), "deb_tar_path")
                path = "" if name == "." else name[2:].rstrip("/")
                require(path or name in (".", "./"), "deb_tar_path")
                require(not path or (not path.startswith("/")
                                     and path == str(PurePosixPath(path))
                                     and ".." not in PurePosixPath(path).parts
                                     and "\\" not in path), "deb_tar_path")
                require(path not in seen, "deb_tar_duplicate")
                seen.add(path)
                require(member.type in (tarfile.REGTYPE, tarfile.DIRTYPE,
                                        tarfile.SYMTYPE) and not member.pax_headers,
                        "deb_tar_type")
                require(path or member.isdir(), "deb_tar_path")
                require(0 <= member.size <= maximum, "deb_tar_member_budget")
                if member.issym():
                    require(member.size == 0 and bool(re.fullmatch(
                        r"[A-Za-z0-9._+-]+", member.linkname))
                        and member.linkname not in (".", ".."), "deb_tar_link")
                    result["/" + path] = {"type": "symlink", "target": member.linkname}
                elif member.isdir():
                    require(member.size == 0, "deb_tar_directory")
                    result["/" + path] = {"type": "directory"}
                else:
                    body = archive.extractfile(member).read(maximum + 1)
                    require(len(body) == member.size, "deb_tar_short_member")
                    result["/" + path] = {
                        "type": "file", "bytes": len(body), "sha256": sha(body), "body": body
                    }
                end = member.offset_data + member.size
                position = (end + 511) & ~511
                require(position <= len(raw) and not any(raw[end:position]),
                        "deb_tar_padding")
    except tarfile.TarError as error:
        raise ValueError("deb_tar_invalid") from error
    require(len(raw) - position >= 1024 and not any(raw[position:]),
            "deb_tar_trailing")
    # A lexical child of a symlink or regular file is not an unambiguous
    # installable payload path. Never try to resolve links from package data.
    for path in result:
        for parent in PurePosixPath(path).parents:
            node = result.get(str(parent))
            require(node is None or node["type"] == "directory",
                    "deb_tar_ambiguous_ancestor")
    return result


def package(raw, expected_name):
    require(expected_name in ("libexpat1", "libexpat1-dev"), "deb_package_name")
    members = ar_members(raw)
    control = tar_members(xz_bounded(members["control.tar.xz"], MAX_CONTROL_TAR),
                          MAX_CONTROL_TAR)
    metadata = control.get("/control", {})
    require(metadata.get("type") == "file" and metadata["bytes"] <= 32 * 1024,
            "deb_control_missing")
    try:
        lines = metadata["body"].decode("utf-8").splitlines()
    except UnicodeDecodeError as error:
        raise ValueError("deb_control_encoding") from error
    fields = {}
    previous = None
    for line in lines:
        if line.startswith((" ", "\t")):
            require(previous is not None and previous not in
                    {"Package", "Version", "Architecture", "Source"},
                    "deb_control_continuation")
            continue
        key, separator, value = line.partition(": ")
        require(bool(separator) and key not in fields, "deb_control_fields")
        fields[key] = value
        previous = key
    require(fields.get("Package") == expected_name
            and fields.get("Version") == VERSION
            and fields.get("Architecture") == ARCH
            and fields.get("Source") in ("expat", f"expat ({VERSION})"),
            "deb_control_identity")
    data = tar_members(xz_bounded(members["data.tar.xz"], MAX_DATA_TAR),
                       MAX_DATA_TAR)
    return data


def bind(runtime_raw, sdk_raw, active, python_build):
    """Compare exact package payloads to four active OCI ELF and build DATA."""
    runtime = package(runtime_raw, "libexpat1")
    sdk = package(sdk_raw, "libexpat1-dev")
    require(type(active) is dict and set(active) == set(LIBRARIES) | MODULES,
            "deb_active_closure")
    for alias, target in LIBRARIES.items():
        path = LIB_DIR + target
        file = runtime.get(path, {})
        link = runtime.get(LIB_DIR + alias, {})
        row = active[alias]
        require(file.get("type") == "file" and file.get("sha256") == row.get("sha256")
                and row.get("target") == path, "deb_runtime_elf_bytes")
        require(link == {"type": "symlink", "target": target}
                and row.get("alias") == LIB_DIR + alias,
                "deb_runtime_alias")
    require(type(python_build) is dict, "deb_python_build")
    for path, key in HEADERS.items():
        row = sdk.get(path, {})
        require(row.get("type") == "file" and row.get("sha256") == python_build.get(key),
                "deb_sdk_header_bytes")
    modules = python_build.get("modules")
    require(type(modules) is dict and set(modules) == MODULES,
            "deb_python_module_closure")
    for name in MODULES:
        require(type(modules[name]) is dict
                and modules[name].get("new_sha256") == active[name].get("sha256"),
                "deb_python_module_bytes")
    return {
        "schema": "pamolive.expat-deb-payload-binding/1",
        "runtime_sha256": sha(runtime_raw),
        "sdk_sha256": sha(sdk_raw),
        "libraries": {key: active[key]["sha256"] for key in sorted(LIBRARIES)},
        "headers": {key: sdk[key]["sha256"] for key in sorted(HEADERS)},
        "python_modules": {key: active[key]["sha256"] for key in sorted(MODULES)},
        "source_to_binary_proved": False,
        "product_qualified": False,
        "authorizes_exception": False,
    }
