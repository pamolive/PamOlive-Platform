#!/bin/sh
# Build a candidate ncurses-bin backport from authenticated public materials.
# This script must run in a disposable Debian trixie builder with build deps
# already installed. It does not install the candidate into PamOlive.
set -eu
umask 077

if [ "$#" -ne 5 ]; then
    echo "usage: $0 MATERIALS NEW-WORKDIR DEBIAN-KEYRING MAINTAINERS-KEYRING UPSTREAM-KEYRING" >&2
    exit 2
fi
materials=$1
workdir=$2
debian_keyring=$3
maintainers_keyring=$4
upstream_keyring=$5
case "$materials:$workdir" in
    /*:/*) ;;
    *) echo "materials and workdir must be absolute paths" >&2; exit 2 ;;
esac
if [ -n "${DEB_BUILD_OPTIONS:-}" ] || [ -n "${DEB_BUILD_PROFILES:-}" ]; then
    echo "inherited Debian build options or profiles are forbidden" >&2
    exit 2
fi
test ! -e "$workdir" || { echo "workdir already exists" >&2; exit 2; }
mkdir -m 0700 "$workdir"
repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)

PYTHONPATH="$repo_root" python -m deploy.ncurses_remediation \
    --materials "$materials" \
    --output "$workdir/prepared" \
    --debian-keyring "$debian_keyring" \
    --debian-keyring "$maintainers_keyring" \
    --upstream-keyring "$upstream_keyring"

source_dir="$workdir/ncurses-6.5+20250216"
dpkg-source -x "$materials/ncurses_6.5+20250216-2.dsc" "$source_dir"
patch_name=04-pamolive-infocmp-20251213.patch
install -m 0644 "$workdir/prepared/$patch_name" "$source_dir/debian/patches/$patch_name"
printf '%s\n' "$patch_name" >> "$source_dir/debian/patches/series"
(cd "$source_dir" && patch --fuzz=0 -p1 -i "debian/patches/$patch_name")

PYTHONPATH="$repo_root" python - "$source_dir" "$workdir/prepared/SOURCE-PREPARATION.json" <<'PY'
import hashlib
import json
import pathlib
import sys
from deploy import ncurses_remediation as pinned

source = pathlib.Path(sys.argv[1])
receipt = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
if receipt.get("schema") != "pamolive.ncurses-infocmp-source-preparation.v1":
    raise SystemExit("Unexpected source preparation receipt")
if receipt.get("binary_built") is not False or receipt.get("image_scan_passed") is not False:
    raise SystemExit("Source preparation receipt overclaims qualification")
if receipt.get("original_infocmp_sha256") != pinned.ORIGINAL_INFOCMP_SHA256:
    raise SystemExit("Original source hash is not the pinned Debian source")
if receipt.get("patched_infocmp_sha256") != pinned.PATCHED_INFOCMP_SHA256:
    raise SystemExit("Patched source hash is not the pinned backport")
actual = hashlib.sha256((source / "progs/infocmp.c").read_bytes()).hexdigest()
if actual != receipt["patched_infocmp_sha256"]:
    raise SystemExit("Patched infocmp source does not match signed-material preparation")
changelog = source / "debian/changelog"
original = changelog.read_bytes()
entry = b"""ncurses (6.5+20250216-2+pamolive1) trixie; urgency=medium

  * Backport the signed upstream infocmp -i bound check for CVE-2025-69720.

 -- PamOlive Local Build <noreply@pamolive.invalid>  Sun, 14 Dec 2025 00:00:00 +0000

"""
changelog.write_bytes(entry + original)
PY

# Debian rules uses `chmod -x` without an explicit user class for examples.
# GNU chmod consults the umask in that form. Keep private preparation at 077,
# then use the normal package-build mask only inside the 0700 work directory.
(cd "$source_dir" && umask 022 && DEB_BUILD_OPTIONS=parallel=2 DEB_BUILD_PROFILES= dpkg-buildpackage -B -us -uc)
candidate="$workdir/ncurses-bin_6.5+20250216-2+pamolive1_amd64.deb"
test -f "$candidate" && test ! -L "$candidate" || {
    echo "expected ncurses-bin candidate missing or linked" >&2; exit 1;
}
candidate_sha=$(sha256sum "$candidate" | cut -d ' ' -f 1)
test "$(dpkg-deb --field "$candidate" Package)" = ncurses-bin || {
    echo "candidate Package mismatch" >&2; exit 1;
}
test "$(dpkg-deb --field "$candidate" Version)" = '6.5+20250216-2+pamolive1' || {
    echo "candidate Version mismatch" >&2; exit 1;
}
test "$(dpkg-deb --field "$candidate" Architecture)" = amd64 || {
    echo "candidate Architecture mismatch" >&2; exit 1;
}
test "$(dpkg-deb --field "$candidate" Essential)" = yes || {
    echo "candidate Essential field mismatch" >&2; exit 1;
}
dpkg-deb --contents "$candidate" > "$workdir/package-contents.txt"
grep -q ' ./usr/bin/infocmp$' "$workdir/package-contents.txt" || {
    echo "candidate infocmp payload missing" >&2; exit 1;
}
dpkg-deb --fsys-tarfile "$candidate" > "$workdir/package-fs.tar"
PYTHONPATH="$repo_root" python - "$workdir/package-fs.tar" <<'PY'
import pathlib
import sys
from deploy.ncurses_remediation import verify_infocmp_payload

digest = verify_infocmp_payload(pathlib.Path(sys.argv[1]))
print(f"infocmp ELF sha256={digest}")
PY
test "$(sha256sum "$candidate" | cut -d ' ' -f 1)" = "$candidate_sha" || {
    echo "candidate changed during verification" >&2; exit 1;
}
printf 'candidate sha256=%s\n' "$candidate_sha"
echo "Candidate only: no installation, image scan or exception was performed."
