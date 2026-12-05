"""Recheck an extracted GCC candidate artifact before isolated installation.

This verifies bytes and Debian metadata; it never grants release authority or
claims that dependencies, tests, ABI, consumers or the product image passed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
import zipfile
from contextlib import contextmanager
from email.parser import Parser
from pathlib import Path, PurePosixPath

from qualification.gcc_102010.standard_runner_candidate import (
    MAX_PACKAGE_SET,
    PACKAGES,
    SOURCE_HASHES,
    VERSION,
    valid_source_field,
)

MAX_REPORT = 4 * 1024 * 1024
MAX_METADATA = 2 * 1024 * 1024
MAX_PACKAGE = 128 * 1024 * 1024
MAX_ARCHIVE = 512 * 1024 * 1024
MAX_ZIP_MEMBERS = 4096
MAX_ZIP_DECLARED = 4 * 1024 * 1024 * 1024


def require(value: bool, reason: str) -> None:
    if not value:
        raise ValueError(reason)


def regular(path: Path, limit: int) -> None:
    value = path.lstat()
    require(
        stat.S_ISREG(value.st_mode) and value.st_nlink == 1 and 0 < value.st_size <= limit,
        f"unsafe_file:{path.name}",
    )


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def copy_archive(source: Path, destination: Path, expected_sha256: str) -> None:
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", expected_sha256) is not None, "archive_hash")
    require(not source.is_symlink(), "archive_symlink")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(source, flags), "rb") as stream:
        value = os.fstat(stream.fileno())
        require(
            stat.S_ISREG(value.st_mode) and 0 < value.st_size <= MAX_ARCHIVE,
            "archive_file",
        )
        checksum = hashlib.sha256()
        written = 0
        with destination.open("xb") as output:
            while chunk := stream.read(1024 * 1024):
                written += len(chunk)
                require(written <= MAX_ARCHIVE, "archive_size")
                checksum.update(chunk)
                output.write(chunk)
        require(written == value.st_size, "archive_changed")
    require(f"sha256:{checksum.hexdigest()}" == expected_sha256, "archive_hash_mismatch")


def extract_required(archive_path: Path, destination: Path) -> None:
    stem = f"gcc-14_{VERSION}_amd64"
    required = {"candidate-report.json"}
    required.update(f"binaries/{name}_{VERSION}_amd64.deb" for name in PACKAGES)
    required.update({f"binaries/{stem}.changes", f"binaries/{stem}.buildinfo"})
    seen: set[str] = set()
    total = 0
    with zipfile.ZipFile(archive_path) as archive:
        require(len(archive.infolist()) <= MAX_ZIP_MEMBERS, "zip_member_count")
        for member in archive.infolist():
            name = member.filename
            path = PurePosixPath(name)
            canonical = path.as_posix() + ("/" if member.is_dir() else "")
            require(
                name not in seen
                and not path.is_absolute()
                and ".." not in path.parts
                and "\\" not in name
                and ":" not in name
                and name == canonical,
                "zip_path",
            )
            seen.add(name)
            mode = member.external_attr >> 16
            require(not stat.S_ISLNK(mode), "zip_symlink")
            total += member.file_size
            require(total <= MAX_ZIP_DECLARED, "zip_declared_size")
            if member.is_dir():
                require(name in {"binaries/", "test-protocols/"}, "zip_directory")
                continue
            if name.startswith("binaries/"):
                require(name in required, "zip_binary_set")
            if name not in required:
                continue
            limit = (
                MAX_REPORT
                if name == "candidate-report.json"
                else MAX_METADATA
                if name.endswith((".changes", ".buildinfo"))
                else MAX_PACKAGE
            )
            require(0 < member.file_size <= limit, "zip_required_size")
            target = destination / name
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with archive.open(member) as source, target.open("xb") as output:
                written = 0
                while chunk := source.read(1024 * 1024):
                    written += len(chunk)
                    require(written <= limit, "zip_extracted_size")
                    output.write(chunk)
                require(written == member.file_size, "zip_extracted_size")
    require(required.issubset(seen), "zip_required_set")


def unique_pairs(pairs: list[tuple[str, object]]) -> dict:
    value = {}
    for key, item in pairs:
        require(key not in value, "duplicate_json_key")
        value[key] = item
    return value


def read_report(path: Path) -> dict:
    regular(path, MAX_REPORT)
    value = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_pairs)
    require(isinstance(value, dict), "report_type")
    return value


def read_deb822(path: Path) -> dict[str, str]:
    regular(path, MAX_METADATA)
    value = Parser().parsestr(path.read_text(encoding="utf-8"))
    require(not value.defects and not value.is_multipart(), "deb822_format")
    for field in ("Source", "Version", "Architecture", "Checksums-Sha256"):
        require(len(value.get_all(field, [])) == 1, f"deb822_field:{field}")
    return {key: item for key, item in value.items()}


def checksums(field: str) -> dict[str, tuple[str, int]]:
    result: dict[str, tuple[str, int]] = {}
    for line in field.splitlines():
        if not line.strip():
            continue
        parts = line.split()
        require(len(parts) == 3, "checksum_format")
        hash_value, size, name = parts
        require(
            re.fullmatch(r"[0-9a-f]{64}", hash_value) is not None
            and size.isdecimal()
            and Path(name).name == name
            and name not in result,
            "checksum_identity",
        )
        result[name] = (hash_value, int(size))
    require(bool(result), "checksum_empty")
    return result


def package_field(path: Path, field: str) -> str:
    result = subprocess.run(
        ["dpkg-deb", "-f", str(path), field],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    return result.stdout.strip()


def verify(root: Path, expected_revision: str) -> dict:
    require(re.fullmatch(r"[0-9a-f]{40}", expected_revision) is not None, "revision")
    require(not root.is_symlink(), "artifact_directory")
    root = root.resolve(strict=True)
    require(root.is_dir(), "artifact_directory")
    report = read_report(root / "candidate-report.json")
    require(report.get("schema") == "pamolive.gcc-binary-lab-candidate/1", "report_schema")
    require(report.get("revision") == expected_revision, "report_revision")
    require(report.get("source_hashes") == SOURCE_HASHES, "report_sources")
    require(report.get("phase") == "packages_built_unqualified", "report_phase")
    for field in (
        "authority",
        "binary_build_candidate",
        "abi_qualified",
        "dependency_closure_verified",
        "consumers_qualified",
        "image_scan_passed",
    ):
        require(report.get(field) is False, f"premature_authority:{field}")
    build = report.get("build", {})
    require(
        build.get("client_rc") == 0
        and build.get("exit_code") == 0
        and build.get("oom_killed") is False
        and build.get("log_truncated") is False
        and build.get("stop_reason") == [],
        "build_not_complete",
    )
    collected = report.get("collected", {})
    require(collected.get("package_build_completed") is True, "package_build_incomplete")
    require(
        collected.get("metadata", {}).get("checksums_sha256_verified") is True,
        "metadata_not_verified",
    )
    builder_id = report.get("builder_image_id")
    require(
        isinstance(builder_id, str)
        and re.fullmatch(r"sha256:[0-9a-f]{64}", builder_id) is not None
        and report.get("container", {}).get("image_id") == builder_id,
        "builder_identity",
    )
    binaries = root / "binaries"
    require(binaries.is_dir() and not binaries.is_symlink(), "binary_directory")
    stem = f"gcc-14_{VERSION}_amd64"
    expected_names = {f"{name}_{VERSION}_amd64.deb" for name in PACKAGES}
    expected_names.update({f"{stem}.changes", f"{stem}.buildinfo"})
    require({path.name for path in binaries.iterdir()} == expected_names, "binary_file_set")
    reported = collected.get("packages")
    require(isinstance(reported, list) and len(reported) == len(PACKAGES), "reported_packages")
    by_name = {item.get("name"): item for item in reported if isinstance(item, dict)}
    require(len(by_name) == len(PACKAGES) and set(by_name) == set(PACKAGES), "package_names")
    changes_path = binaries / f"{stem}.changes"
    buildinfo_path = binaries / f"{stem}.buildinfo"
    changes, buildinfo = read_deb822(changes_path), read_deb822(buildinfo_path)
    for metadata in (changes, buildinfo):
        require(
            metadata["Source"] == "gcc-14"
            and metadata["Version"] == VERSION
            and metadata["Architecture"] == "amd64",
            "metadata_identity",
        )
    require(buildinfo.get("Build-Architecture") == "amd64", "build_architecture")
    changes_hashes = checksums(changes["Checksums-Sha256"])
    buildinfo_hashes = checksums(buildinfo["Checksums-Sha256"])
    require(
        changes_hashes.get(buildinfo_path.name)
        == (digest(buildinfo_path), buildinfo_path.stat().st_size),
        "buildinfo_checksum",
    )
    packages = []
    total = 0
    for name in PACKAGES:
        path = binaries / f"{name}_{VERSION}_amd64.deb"
        regular(path, MAX_PACKAGE)
        size = path.stat().st_size
        total += size
        require(total <= MAX_PACKAGE_SET, "package_budget")
        checksum = digest(path)
        item = by_name[name]
        require(
            item.get("path") == path.name
            and item.get("sha256") == checksum
            and item.get("size") == size
            and changes_hashes.get(path.name) == (checksum, size)
            and buildinfo_hashes.get(path.name) == (checksum, size),
            f"package_checksum:{name}",
        )
        fields = [
            package_field(path, field)
            for field in ("Package", "Version", "Architecture", "Source", "Depends")
        ]
        require(
            fields == item.get("fields")
            and fields[:3] == [name, VERSION, "amd64"]
            and valid_source_field(name, fields[3]),
            f"package_control:{name}",
        )
        packages.append({"name": name, "sha256": checksum, "size": size, "depends": fields[4]})
    return {
        "schema": "pamolive.gcc14-candidate-artifact-recheck/1",
        "revision": expected_revision,
        "builder_image_id": builder_id,
        "packages": packages,
        "package_total_bytes": total,
        "changes_sha256": digest(changes_path),
        "buildinfo_sha256": digest(buildinfo_path),
        "artifact_rechecked": True,
        "installable_closure_verified": False,
        "release_authority": False,
    }


@contextmanager
def verified_extract(archive: Path, expected_sha256: str, expected_revision: str):
    with tempfile.TemporaryDirectory(prefix="pamolive-gcc-recheck-") as temporary:
        private = Path(temporary)
        copy_archive(archive, private / "candidate.zip", expected_sha256)
        extracted = private / "extracted"
        extracted.mkdir(mode=0o700)
        extract_required(private / "candidate.zip", extracted)
        result = verify(extracted, expected_revision)
        result["github_archive_sha256"] = expected_sha256
        yield extracted, result


def verify_archive(archive: Path, expected_sha256: str, expected_revision: str) -> dict:
    with verified_extract(archive, expected_sha256, expected_revision) as (_, result):
        return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--expected-revision", required=True)
    parser.add_argument("--expected-archive-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = verify_archive(args.archive, args.expected_archive_sha256, args.expected_revision)
    args.output.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
