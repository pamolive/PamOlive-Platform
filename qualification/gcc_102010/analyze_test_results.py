"""Bounded diagnostic of gcc-14-test-results, without release authority."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import lzma
import os
import re
import stat
import tarfile
from pathlib import Path, PurePosixPath

MAX_DEB = 128 * 1024 * 1024
MAX_MEMBER = 64 * 1024 * 1024
MAX_UNCOMPRESSED = 128 * 1024 * 1024
MAX_RESULTS_TEXT = 64 * 1024 * 1024
MAX_TOTAL_TEXT = 256 * 1024 * 1024
MAX_XZ_MEMORY = 128 * 1024 * 1024
MAX_ADVERSE = 1_000
MAX_TOTAL_ADVERSE = 5_000
MAX_REGRESSION = 50
MAX_CASE_LINE = 2_048
SUITES = frozenset(
    {
        "g++",
        "gcc",
        "gdc",
        "gfortran",
        "gm2",
        "gnat",
        "go",
        "jit",
        "libatomic",
        "libffi",
        "libgo",
        "libgomp",
        "libitm",
        "libphobos",
        "libstdc++",
        "obj-c++",
        "objc",
        "rust",
    }
)
STATUSES = frozenset(
    {"PASS", "FAIL", "UNRESOLVED", "XPASS", "XFAIL", "UNSUPPORTED", "UNTESTED", "ERROR", "WARNING"}
)
ADVERSE = frozenset({"FAIL", "UNRESOLVED", "XPASS", "ERROR"})
REGRESSION = "priority_queues_erase_if.cc"


def require(value: bool, reason: str) -> None:
    if not value:
        raise ValueError(reason)


def read_package(package: Path) -> bytes:
    require(not package.is_symlink(), "package_symlink")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    with os.fdopen(os.open(package, flags), "rb") as stream:
        value = os.fstat(stream.fileno())
        require(stat.S_ISREG(value.st_mode) and 0 < value.st_size <= MAX_DEB, "package_file")
        raw = stream.read(MAX_DEB + 1)
        require(len(raw) == value.st_size, "package_changed_or_oversized")
        return raw


def data_archive(package: bytes) -> bytes:
    found: dict[str, bytes] = {}
    with io.BytesIO(package) as stream:
        require(stream.read(8) == b"!<arch>\n", "ar_magic")
        while header := stream.read(60):
            require(len(header) == 60 and header[58:] == b"`\n", "ar_header")
            name = header[:16].decode("ascii").strip().removesuffix("/")
            size_text = header[48:58].decode("ascii").strip()
            require(size_text.isdecimal(), "ar_size")
            size = int(size_text)
            require(
                name in {"debian-binary", "control.tar.xz", "data.tar.xz"}
                and name not in found
                and size <= MAX_DEB,
                "ar_member",
            )
            require(stream.tell() + size + size % 2 <= len(package), "ar_truncated")
            if name in {"debian-binary", "data.tar.xz"}:
                data = stream.read(size)
                require(len(data) == size, "ar_truncated")
                found[name] = data
            else:
                stream.seek(size, io.SEEK_CUR)
                found[name] = b""
            if size % 2:
                require(stream.read(1) == b"\n", "ar_padding")
    require(set(found) == {"debian-binary", "control.tar.xz", "data.tar.xz"}, "ar_set")
    require(found["debian-binary"] == b"2.0\n", "deb_version")
    return found["data.tar.xz"]


def limited_xz(raw: bytes, limit: int) -> bytes:
    try:
        decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=MAX_XZ_MEMORY)
    except lzma.LZMAError as error:
        raise ValueError("xz_decoder") from error
    output = io.BytesIO()
    position = 0
    while position < len(raw):
        chunk = raw[position : position + 65_536]
        position += len(chunk)
        while True:
            try:
                data = decoder.decompress(chunk, max_length=limit - output.tell() + 1)
            except lzma.LZMAError as error:
                raise ValueError("xz_memlimit_or_corrupt") from error
            output.write(data)
            require(output.tell() <= limit, "decompressed_size")
            if decoder.eof:
                require(not decoder.unused_data and position == len(raw), "xz_trailing")
                return output.getvalue()
            if decoder.needs_input:
                break
            require(bool(data) or bool(chunk), "xz_stalled")
            chunk = b""
    raise ValueError("xz_incomplete")


def bounded_decompress(member: tarfile.TarInfo, archive: tarfile.TarFile) -> bytes:
    require(member.isfile() and 0 < member.size <= MAX_MEMBER, "member_size")
    compressed = archive.extractfile(member)
    require(compressed is not None, "member_read")
    raw = compressed.read(MAX_MEMBER + 1)
    require(len(raw) == member.size, "member_read")
    if member.name.endswith(".xz"):
        data = limited_xz(raw, MAX_RESULTS_TEXT)
    elif member.name.endswith(".gz"):
        with gzip.open(io.BytesIO(raw), "rb") as stream:
            data = stream.read(MAX_RESULTS_TEXT + 1)
    else:
        raise ValueError("member_compression")
    require(0 < len(data) <= MAX_RESULTS_TEXT, "decompressed_size")
    return data


def inspect(package: Path, expected_sha256: str) -> dict:
    require(re.fullmatch(r"[0-9a-f]{64}", expected_sha256) is not None, "expected_hash")
    raw_package = read_package(package)
    actual = hashlib.sha256(raw_package).hexdigest()
    require(actual == expected_sha256, "package_hash")
    suites: dict[str, dict[str, int]] = {}
    adverse: dict[str, list[str]] = {}
    regression: list[str] = []
    summary_sha = ""
    seen: set[str] = set()
    total_size = 0
    total_text = 0
    total_adverse = 0
    tar_bytes = limited_xz(data_archive(raw_package), MAX_UNCOMPRESSED)
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as archive:
        for member in archive:
            require(len(seen) < 1000, "tar_member_count")
            name = member.name.removeprefix("./")
            path = PurePosixPath(name)
            require(
                name not in seen and not path.is_absolute() and ".." not in path.parts,
                "tar_path",
            )
            seen.add(name)
            total_size += member.size
            require(total_size <= MAX_UNCOMPRESSED, "tar_total_size")
            if member.issym():
                require(
                    name == "usr/share/doc/gcc-14-test-results"
                    and member.linkname == "gcc-14-base",
                    "tar_symlink",
                )
                continue
            require(member.isdir() or member.isfile(), "tar_type")
            require(
                name in {".", "usr", "usr/share", "usr/share/doc"}
                or name == "usr/share/doc/gcc-14-base"
                or name.startswith("usr/share/doc/gcc-14-base/"),
                "tar_scope",
            )
            if name == "usr/share/doc/gcc-14-base/test-summary.gz":
                summary = bounded_decompress(member, archive)
                total_text += len(summary)
                require(total_text <= MAX_TOTAL_TEXT, "text_total_size")
                summary_sha = hashlib.sha256(summary).hexdigest()
            elif name.startswith("usr/share/doc/gcc-14-base/test/") and name.endswith(".sum.xz"):
                suite = path.name.removesuffix(".sum.xz")
                require(suite not in suites, "suite_duplicate")
                contents = bounded_decompress(member, archive)
                total_text += len(contents)
                require(total_text <= MAX_TOTAL_TEXT, "text_total_size")
                lines = contents.decode("utf-8", errors="replace")
                counts: dict[str, int] = {}
                failures: list[str] = []
                for line in lines.splitlines():
                    status = line.split(":", 1)[0]
                    if status in STATUSES:
                        counts[status] = counts.get(status, 0) + 1
                        if status in ADVERSE:
                            require(len(line) <= MAX_CASE_LINE, "case_line_size")
                            failures.append(line)
                            total_adverse += 1
                            require(len(failures) <= MAX_ADVERSE, "adverse_limit")
                            require(total_adverse <= MAX_TOTAL_ADVERSE, "adverse_total")
                    if REGRESSION in line:
                        require(len(line) <= MAX_CASE_LINE, "regression_line_size")
                        regression.append(line)
                        require(len(regression) <= MAX_REGRESSION, "regression_count")
                suites[suite] = counts
                adverse[suite] = failures
            elif name.endswith("test-run-disabled"):
                raise ValueError("test_run_disabled")
    require(bool(summary_sha), "test_summary_missing")
    return {
        "schema": "pamolive.gcc14-test-results-diagnostic/1",
        "package_sha256": actual,
        "qualification": False,
        "test_summary_sha256": summary_sha,
        "suites": suites,
        "missing_stock_suites": sorted(SUITES - suites.keys()),
        "extra_suites": sorted(suites.keys() - SUITES),
        "adverse_cases": adverse,
        "regression_matches": regression,
        "regression_pass_line_observed": any(line.startswith("PASS:") for line in regression),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("--expected-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = inspect(args.package, args.expected_sha256)
    serialized = json.dumps(report, sort_keys=True, indent=2) + "\n"
    require(len(serialized.encode("utf-8")) <= 16 * 1024 * 1024, "report_size")
    args.output.write_text(serialized, encoding="utf-8")


if __name__ == "__main__":
    main()
