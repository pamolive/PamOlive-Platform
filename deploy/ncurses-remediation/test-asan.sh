#!/bin/sh
# Rebuild both ASan binaries from authenticated, exact Debian source in a
# disposable Linux builder. No arbitrary binary path is accepted.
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
test ! -e "$workdir" || { echo "workdir already exists" >&2; exit 2; }
mkdir -m 0700 "$workdir"
repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
PYTHONPATH="$repo_root" python -m deploy.ncurses_remediation \
    --materials "$materials" \
    --output "$workdir/prepared" \
    --debian-keyring "$debian_keyring" \
    --debian-keyring "$maintainers_keyring" \
    --upstream-keyring "$upstream_keyring"

old="$workdir/old"
new="$workdir/new"
dpkg-source -x "$materials/ncurses_6.5+20250216-2.dsc" "$old"
cp -a "$old" "$new"
(cd "$new" && patch --fuzz=0 -p1 \
    -i "$workdir/prepared/04-pamolive-infocmp-20251213.patch")

check_source_hashes() {
    PYTHONPATH="$repo_root" python - "$old" "$new" "$workdir/prepared/SOURCE-PREPARATION.json" <<'PY'
import hashlib
import json
import pathlib
import sys
from deploy import ncurses_remediation as pinned

old = pathlib.Path(sys.argv[1]) / "progs/infocmp.c"
new = pathlib.Path(sys.argv[2]) / "progs/infocmp.c"
prepared = pathlib.Path(sys.argv[3]).parent
receipt = json.loads((prepared / "SOURCE-PREPARATION.json").read_text(encoding="utf-8"))
if receipt.get("schema") != "pamolive.ncurses-infocmp-source-preparation.v1":
    raise SystemExit("Unexpected source preparation receipt")
if receipt.get("binary_built") is not False or receipt.get("image_scan_passed") is not False:
    raise SystemExit("Source preparation receipt overclaims qualification")
expected = (
    ("original_infocmp_sha256", pinned.ORIGINAL_INFOCMP_SHA256),
    ("patched_infocmp_sha256", pinned.PATCHED_INFOCMP_SHA256),
    ("quilt_patch_sha256", pinned.QUILT_PATCH_SHA256),
    ("fixture_sha256", pinned.FIXTURE_SHA256),
)
if any(receipt.get(field) != digest for field, digest in expected):
    raise SystemExit("Source preparation receipt differs from pinned inputs")
for path, field in (
    (prepared / "04-pamolive-infocmp-20251213.patch", "quilt_patch_sha256"),
    (prepared / "evil_sgr.ti", "fixture_sha256"),
):
    if hashlib.sha256(path.read_bytes()).hexdigest() != receipt[field]:
        raise SystemExit(f"Prepared input changed: {path}")
for path, field in (
    (old, "original_infocmp_sha256"),
    (new, "patched_infocmp_sha256"),
):
    if hashlib.sha256(path.read_bytes()).hexdigest() != receipt[field]:
        raise SystemExit(f"Source changed: {path}")
PY
}
check_source_hashes

build_asan() {
    tree=$1
    label=$2
    (cd "$tree" && \
        CC=clang CFLAGS='-O1 -g -fsanitize=address' LDFLAGS='-fsanitize=address' \
        ./configure --enable-widec --without-ada > "$workdir/$label-configure.log" 2>&1 && \
        make -j2 > "$workdir/$label-make.log" 2>&1)
    test -x "$tree/progs/tic" && test -x "$tree/progs/infocmp" || {
        echo "$label ASan binaries missing" >&2; exit 1;
    }
}
build_asan "$old" old
build_asan "$new" new
check_source_hashes

fixture="$workdir/prepared/evil_sgr.ti"
db="$workdir/terminfo"
"$old/progs/tic" -x -o "$db" "$fixture" > "$workdir/tic.out" 2> "$workdir/tic.err"
test -s "$db/e/evil_sgr" || { echo "synthetic terminfo was not compiled" >&2; exit 1; }

set +e
TERMINFO="$db" timeout 10 "$old/progs/infocmp" -i evil_sgr \
    > "$workdir/old.out" 2> "$workdir/old.err"
old_status=$?
set -e
if [ "$old_status" -eq 0 ] ||
    ! grep -q 'AddressSanitizer: stack-buffer-overflow' "$workdir/old.err" ||
    ! grep -Eq 'in analyze_string .*infocmp\.c:[0-9]+' "$workdir/old.err"; then
    echo "old exact-source binary did not reproduce the expected ASan finding" >&2
    exit 1
fi
TERMINFO="$db" timeout 10 "$new/progs/infocmp" -i evil_sgr \
    > "$workdir/new.out" 2> "$workdir/new.err"
if grep -q 'AddressSanitizer:' "$workdir/new.err"; then
    echo "patched exact-source binary still has an ASan finding" >&2
    exit 1
fi
check_source_hashes
sha256sum "$old/progs/infocmp" "$new/progs/infocmp"
echo "Red old and green patched exact-source ASan binaries on synthetic terminfo."
