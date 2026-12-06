"""Prepare a narrow, authenticated ncurses infocmp source backport.

This module does not build a Debian package or authorize an image-scan exception.
Only public source materials are read; generated files are written to a new
output directory after every identity and signature check succeeds.
"""

from __future__ import annotations

import argparse
import difflib
import gzip
import hashlib
import json
import os
import re
import struct
import subprocess
import tarfile
from pathlib import Path

MATERIALS = {
    "ncurses_6.5+20250216-2.dsc": (
        3_890,
        "00539cc2bc6bb84be1b8a8a5decf606682e14b6f39b76b9aa090e65d2c2d4580",
    ),
    "ncurses_6.5+20250216.orig.tar.gz": (
        3_774_714,
        "b37baafa436e7133bb12a185cb8f60e1599b1947e9f0181c76f3190acf28b6eb",
    ),
    "ncurses_6.5+20250216.orig.tar.gz.asc": (
        729,
        "64f4d17923322176c44079f18f170e2164a59d551d7e4e9c1a6e4eebedc5dd6f",
    ),
    "ncurses_6.5+20250216-2.debian.tar.xz": (
        50_420,
        "546930a8992ae3325d8c38378f290265d969cf6333cfae9648ac6d69e1e8a8a6",
    ),
    "ncurses-6.5-20251213.patch.gz": (
        3_444,
        "2f5ddabe050a92d33b1351cb71c3c7cf12e2b6bd495dde0389aae89064412ece",
    ),
    "ncurses-6.5-20251213.patch.gz.asc": (
        729,
        "ae5e933d44a7a4c2113f1fe1c6b394aad6caebd8b37fee11a4f943ea5cbf324c",
    ),
}
DEBIAN_SIGNER = "285F2178A82FE496A2E69E103B106E718D6B31AC"
UPSTREAM_SIGNER = "19882D92DDA4C400C22C0D56CC2AF4472167BE03"
SOURCE_MEMBER = "ncurses-6.5-20250216/progs/infocmp.c"
MAX_TERMINFO_LENGTH = 4096
ORIGINAL_INFOCMP_SHA256 = "a409632f2ac61da2e6f91fb7dd4ffcb66d15391d746ef41a14be590050efb67f"
PATCHED_INFOCMP_SHA256 = "43008ab6058b9325269d419de72eba36450227dcb3500845f4e33e6ca2cbd1b2"
QUILT_PATCH_SHA256 = "747f7630f2936a306968d46178d7f56dda10020d6865b76a9ccd676c246c9016"
FIXTURE_SHA256 = "2191e5dab708df408b3619a1156f9f12861cc153f47900bfb18dc27a20a1c84e"

_BUFFER_OLD = b"    char buf2[MAX_TERMINFO_LENGTH];"
_BUFFER_NEW = b"    char buf2[MAX_TERMINFO_LENGTH + 1];"
_COPY_OLD = re.compile(
    rb"(?m)^(?P<indent>[ \t]+)len = strlen\(cp\);\n"
    rb"(?P=indent)_nc_STRNCPY\(buf2, sp, len\);\n"
    rb"(?P=indent)buf2\[len\] = '\\0';"
)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_infocmp_payload(package_tar: Path) -> str:
    """Prove the candidate contains one regular executable amd64 ELF infocmp."""
    if not package_tar.is_file() or package_tar.is_symlink():
        raise ValueError("Missing or linked package filesystem tar")
    if package_tar.stat().st_size > 30_000_000:
        raise ValueError("Oversized package filesystem tar")
    matches = []
    with tarfile.open(package_tar, mode="r:") as archive:
        for member in archive:
            if member.name.removeprefix("./") == "usr/bin/infocmp":
                matches.append(member)
        if len(matches) != 1:
            raise ValueError("Expected exactly one infocmp tar member")
        member = matches[0]
        if not member.isfile() or not (member.mode & 0o111) or member.size < 64:
            raise ValueError("infocmp must be a regular executable")
        payload = archive.extractfile(member)
        if payload is None:
            raise ValueError("infocmp payload missing")
        executable = payload.read()
    if (
        executable[:6] != b"\x7fELF\x02\x01"
        or struct.unpack_from("<H", executable, 18)[0] != 62
    ):
        raise ValueError("infocmp is not an amd64 ELF64 executable")
    return sha256(executable)


def verify_material_hashes(materials: Path) -> dict[str, str]:
    """Reject missing, substituted or oversized public inputs."""
    result = {}
    for name, (size, expected_hash) in MATERIALS.items():
        path = materials / name
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"Missing or linked material: {name}")
        actual_size = path.stat().st_size
        if actual_size > 8_000_000 or (size and actual_size != size):
            raise ValueError(f"Wrong material size: {name}")
        digest = sha256(path.read_bytes())
        if digest != expected_hash:
            raise ValueError(f"Wrong material SHA-256: {name}")
        result[name] = digest
    return result


def _gpg_path(path: Path) -> str:
    """Git-for-Windows gpgv expects MSYS paths; Linux uses native paths."""
    resolved = path.resolve()
    if os.name == "nt":
        drive = resolved.drive.rstrip(":").lower()
        return f"/{drive}/{resolved.as_posix().split(':', 1)[1].lstrip('/')}"
    return str(resolved)


def _verify_signature(gpgv: str, keyrings: list[Path], files: list[Path], signer: str) -> None:
    command = [gpgv, "--status-fd", "1"]
    for keyring in keyrings:
        if not keyring.is_file():
            raise ValueError(f"Missing keyring: {keyring}")
        command.extend(("--keyring", _gpg_path(keyring)))
    command.extend(_gpg_path(path) for path in files)
    result = subprocess.run(command, capture_output=True, text=True, timeout=30, check=False)
    valid = re.findall(r"(?m)^\[GNUPG:\] VALIDSIG ([0-9A-F]{40})\b", result.stdout)
    if result.returncode or valid != [signer]:
        raise ValueError("Material signature or expected signer verification failed")


def verify_signatures(
    materials: Path,
    *,
    gpgv: str,
    debian_keyrings: list[Path],
    upstream_keyring: Path,
) -> None:
    _verify_signature(
        gpgv, debian_keyrings, [materials / "ncurses_6.5+20250216-2.dsc"], DEBIAN_SIGNER
    )
    _verify_signature(
        gpgv,
        [upstream_keyring],
        [
            materials / "ncurses-6.5-20251213.patch.gz.asc",
            materials / "ncurses-6.5-20251213.patch.gz",
        ],
        UPSTREAM_SIGNER,
    )


def verify_dsc_checksums(materials: Path) -> None:
    dsc = (materials / "ncurses_6.5+20250216-2.dsc").read_text(encoding="utf-8")
    if "Source: ncurses\n" not in dsc or "Version: 6.5+20250216-2\n" not in dsc:
        raise ValueError("Unexpected Debian source identity")
    for name in (
        "ncurses_6.5+20250216.orig.tar.gz",
        "ncurses_6.5+20250216.orig.tar.gz.asc",
        "ncurses_6.5+20250216-2.debian.tar.xz",
    ):
        size, digest = MATERIALS[name]
        if f" {digest} {size} {name}\n" not in dsc:
            raise ValueError(f"Debian DSC does not bind {name}")


def verify_vendor_hunk(patch: bytes) -> None:
    """Ensure the signed upstream diff actually contains the selected fix."""
    marker = b"Index: progs/infocmp.c\n"
    if patch.count(marker) != 1:
        raise ValueError("Signed upstream patch has ambiguous infocmp sections")
    section = patch.split(marker, 1)[1].split(b"\nIndex: ", 1)[0]
    required = (
        b"-    char buf2[MAX_TERMINFO_LENGTH];\n",
        b"+    char buf2[MAX_TERMINFO_LENGTH + 1];\n",
        b"-\t\tlen = strlen(cp);\n",
        b"+\t\tif ((len = strlen(cp)) > MAX_TERMINFO_LENGTH)\n",
        b"+\t\t    len = MAX_TERMINFO_LENGTH;\n",
    )
    if any(section.count(line) != 1 for line in required):
        raise ValueError("Signed upstream patch lacks the exact infocmp bound fix")


def patch_infocmp(source: bytes) -> bytes:
    """Apply exactly the two source changes from upstream; never use fuzzy hunks."""
    marker = b"analyze_string(const char *name, const char *cap, TERMTYPE2 *tp)"
    if (
        source.count(marker) != 1
        or source.count(_BUFFER_OLD) != 1
        or source.index(_BUFFER_OLD) < source.index(marker)
    ):
        raise ValueError("Unexpected infocmp source shape")
    matches = list(_COPY_OLD.finditer(source))
    if len(matches) != 1 or matches[0].start() < source.index(marker):
        raise ValueError("Unexpected vulnerable copy path")
    source = source.replace(_BUFFER_OLD, _BUFFER_NEW, 1)

    def bounded(match: re.Match[bytes]) -> bytes:
        indent = match.group("indent")
        return (
            indent
            + b"if ((len = strlen(cp)) > MAX_TERMINFO_LENGTH)\n"
            + indent
            + b"    len = MAX_TERMINFO_LENGTH;\n"
            + indent
            + b"_nc_STRNCPY(buf2, sp, len);\n"
            + indent
            + b"buf2[len] = '\\0';"
        )

    source, changed = _COPY_OLD.subn(bounded, source)
    if changed != 1:
        raise ValueError("The infocmp copy path was not changed exactly once")
    return source


def adversarial_sgr() -> bytes:
    """Deterministic, synthetic capability exceeding the old 4096-byte buffer."""
    return b"\\E[" + b"1234567;" * 800 + b"m"


def adversarial_terminfo() -> bytes:
    # -i analyzes initialization strings. The long *other* capability is
    # copied while analyzing is1, reaching the vulnerable buf2 path.
    prefix = b"evil_sgr|pamolive-synthetic-overflow,\n\tam,\n\tmir,\n\tmsgr,\n\tis1=\\E[0m,\n\tsgr="
    return prefix + adversarial_sgr() + b",\n"


def verify_old_asan_report(report: bytes, status: int) -> None:
    """Require the pinned old infocmp buffer to be the ASan write target.

    The disposable builder may lack llvm-symbolizer. ASan still reports the
    stack object's source line and byte range, which bind this finding to the
    sole 4096-byte buf2 in the authenticated old infocmp source.
    """
    if status in (0, 124, 125, 126, 127, 137, 143) or status < 0 or len(report) > 1024 * 1024:
        raise ValueError("Old binary did not terminate with a bounded ASan failure")
    if not re.search(rb"(?m)^==[0-9]+==ERROR: AddressSanitizer: stack-buffer-overflow\b", report):
        raise ValueError("Old binary did not report a stack buffer overflow")
    writes = re.findall(rb"(?m)^WRITE of size ([0-9]+) at ", report)
    if len(writes) != 1 or not (MAX_TERMINFO_LENGTH < int(writes[0]) <= len(adversarial_sgr())):
        raise ValueError("Old binary did not write beyond the pinned buffer")
    ranges = re.findall(rb"(?m)^\s+\[([0-9]+), ([0-9]+)\) 'buf2' \(line 850\)$", report)
    if len(ranges) != 1 or int(ranges[0][1]) - int(ranges[0][0]) != MAX_TERMINFO_LENGTH:
        raise ValueError("ASan did not identify the pinned infocmp buf2")
    if not re.search(rb"(?m)^SUMMARY: AddressSanitizer: stack-buffer-overflow\b", report):
        raise ValueError("ASan overflow summary is missing")
    if not re.search(rb"(?m)^==[0-9]+==ABORTING$", report):
        raise ValueError("ASan abort marker is missing")


def _source_member(materials: Path) -> bytes:
    with tarfile.open(materials / "ncurses_6.5+20250216.orig.tar.gz", "r:gz") as archive:
        member = archive.getmember(SOURCE_MEMBER)
        if not member.isfile() or member.size > 200_000:
            raise ValueError("Unexpected infocmp source member")
        stream = archive.extractfile(member)
        if stream is None:
            raise ValueError("Missing infocmp source member")
        return stream.read()


def _debian_patches_do_not_touch_infocmp(materials: Path) -> None:
    with tarfile.open(materials / "ncurses_6.5+20250216-2.debian.tar.xz", "r:xz") as archive:
        series_file = archive.extractfile("debian/patches/series")
        if series_file is None:
            raise ValueError("Missing Debian patch series")
        series = series_file.read().decode("ascii")
        for line in series.splitlines():
            name = line.strip()
            if not name or name.startswith("#"):
                continue
            if "/" in name or "\\" in name or name.startswith("."):
                raise ValueError("Unexpected Debian patch name")
            patch_file = archive.extractfile(f"debian/patches/{name}")
            if patch_file is None or b"progs/infocmp.c" in patch_file.read():
                raise ValueError("Existing Debian patch changes infocmp")


def generate_quilt_patch(original: bytes, patched: bytes) -> bytes:
    lines = difflib.unified_diff(
        original.decode("utf-8").splitlines(keepends=True),
        patched.decode("utf-8").splitlines(keepends=True),
        fromfile="a/progs/infocmp.c",
        tofile="b/progs/infocmp.c",
    )
    header = (
        "Description: Bound infocmp -i capability length (CVE-2025-69720)\n"
        "Origin: upstream, https://invisible-island.net/archives/ncurses/6.5/ncurses-6.5-20251213.patch.gz\n"
        "Bug-Debian: https://security-tracker.debian.org/tracker/CVE-2025-69720\n"
        "Forwarded: not-needed\n"
        "\n"
    )
    return (header + "".join(lines)).encode("utf-8")


def prepare(
    materials: Path,
    output: Path,
    *,
    gpgv: str,
    debian_keyrings: list[Path],
    upstream_keyring: Path,
) -> dict[str, object]:
    hashes = verify_material_hashes(materials)
    verify_signatures(
        materials,
        gpgv=gpgv,
        debian_keyrings=debian_keyrings,
        upstream_keyring=upstream_keyring,
    )
    verify_dsc_checksums(materials)
    _debian_patches_do_not_touch_infocmp(materials)
    compressed = (materials / "ncurses-6.5-20251213.patch.gz").read_bytes()
    vendor_patch = gzip.decompress(compressed)
    if len(vendor_patch) > 100_000:
        raise ValueError("Oversized vendor patch")
    verify_vendor_hunk(vendor_patch)
    original = _source_member(materials)
    if sha256(original) != ORIGINAL_INFOCMP_SHA256:
        raise ValueError("Pinned Debian infocmp source bytes changed")
    patched = patch_infocmp(original)
    if sha256(patched) != PATCHED_INFOCMP_SHA256:
        raise ValueError("Pinned upstream infocmp backport bytes changed")
    quilt_patch = generate_quilt_patch(original, patched)
    fixture = adversarial_terminfo()
    if sha256(quilt_patch) != QUILT_PATCH_SHA256 or sha256(fixture) != FIXTURE_SHA256:
        raise ValueError("Pinned backport patch or synthetic fixture changed")
    receipt: dict[str, object] = {
        "schema": "pamolive.ncurses-infocmp-source-preparation.v1",
        "source_version": "6.5+20250216-2",
        "vulnerability": "CVE-2025-69720",
        "debian_signer": DEBIAN_SIGNER,
        "upstream_signer": UPSTREAM_SIGNER,
        "materials_sha256": hashes,
        "original_infocmp_sha256": sha256(original),
        "patched_infocmp_sha256": sha256(patched),
        "quilt_patch_sha256": sha256(quilt_patch),
        "fixture_sha256": sha256(fixture),
        "binary_built": False,
        "image_scan_passed": False,
        "authorizes_exception": False,
    }
    output.mkdir(parents=True, exist_ok=False)
    (output / "04-pamolive-infocmp-20251213.patch").write_bytes(quilt_patch)
    (output / "evil_sgr.ti").write_bytes(fixture)
    (output / "SOURCE-PREPARATION.json").write_text(
        json.dumps(receipt, sort_keys=True, indent=2) + "\n", encoding="utf-8"
    )
    return receipt


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--materials", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--gpgv", default="gpgv")
    parser.add_argument("--debian-keyring", type=Path, action="append", required=True)
    parser.add_argument("--upstream-keyring", type=Path, required=True)
    args = parser.parse_args()
    prepare(
        args.materials,
        args.output,
        gpgv=args.gpgv,
        debian_keyrings=args.debian_keyring,
        upstream_keyring=args.upstream_keyring,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
