#!/bin/sh
# Build signed ACL 2.4.0 in a disposable Trixie container; do not touch product.
set -eu
umask 077
if [ "$#" -ne 2 ]; then
    echo "usage: $0 MATERIALS NEW-WORKDIR" >&2
    exit 2
fi
materials=$1
workdir=$2
if [ "$materials" != /materials ] || [ "$workdir" != /work/acl ]; then
    echo "only the fixed disposable container paths are permitted" >&2
    exit 2
fi
case "${HOST_UID:-}:${HOST_GID:-}" in
    *[!0-9:]*|:|*:|:*) echo "host ownership IDs are required" >&2; exit 2 ;;
esac
test ! -e "$workdir" || { echo "workdir already exists" >&2; exit 2; }
if [ -n "${DEB_BUILD_OPTIONS:-}" ] || [ -n "${DEB_BUILD_PROFILES:-}" ]; then
    echo "inherited Debian build options or profiles are forbidden" >&2
    exit 2
fi
# Public source and fixtures are traversed by upstream tests as synthetic
# non-root users. The parent bind mount is likewise mode 0755.
mkdir -m 0755 "$workdir"
trap 'chown -R "$HOST_UID:$HOST_GID" /work/acl' EXIT
keyrings="$materials/keyring-extract/usr/share/keyrings"
(cd "$materials" && sha256sum --check <<'HASHES'
b987ebbeb3d498794bad29cd65301b77384978493d8765c94dba8bad8fa325b6  acl_2.4.0-1.dsc
e661131456d2708a01c614a0f400e11d7d1bfaeb6f3e74b75bb980b72f0161a3  acl_2.4.0.orig.tar.xz
5f4f0b9b78821764fe6b88e32aef6ec519628522c211c36706bcb78d6f3f036b  acl_2.4.0.orig.tar.xz.asc
65931c2fb3e821bda67f8d8d72d77e99ac61502748dcdf38b6805fe89339085e  acl_2.4.0-1.debian.tar.xz
HASHES
)
gpgv --status-fd 1 \
    --keyring "$keyrings/debian-keyring.gpg" \
    --keyring "$keyrings/debian-maintainers.gpg" \
    "$materials/acl_2.4.0-1.dsc" > "$workdir/signature-status.txt"
grep -Eq '^\[GNUPG:\] VALIDSIG [0-9A-F]{40,64} ' "$workdir/signature-status.txt"
# Only public, authenticated source follows. Its tree must be traversable by
# the synthetic non-root identities used by the upstream ACL suite.
umask 022
dpkg-source -x "$materials/acl_2.4.0-1.dsc" "$workdir/acl-2.4.0"
test "$(stat -c '%a' "$workdir/acl-2.4.0")" = 755
# The disposable workflow grants read access only to the non-existent
# synthetic block device 91:64. This allows the upstream test to observe the
# kernel's ENXIO response without exposing a host device.
(cd "$workdir/acl-2.4.0" && DEB_BUILD_OPTIONS='nocheck parallel=2' \
    DEB_BUILD_PROFILES= dpkg-buildpackage -B -us -uc)
# The upstream permissions fixture uses bash's shopt but invokes /bin/sh.
# Select bash only inside this disposable container for the test, then restore
# the original Debian shell before probing the installed packages.
test "$(readlink /bin/sh)" = dash
test -x /bin/bash
ln -sfn bash /bin/sh
if (cd "$workdir/acl-2.4.0" && make -j2 check) > "$workdir/upstream-tests.log" 2>&1; then
    upstream_status=0
else
    upstream_status=$?
fi
ln -sfn dash /bin/sh
test "$(readlink /bin/sh)" = dash
test "$upstream_status" -eq 0
suite="$workdir/acl-2.4.0/test-suite.log"
test -f "$suite" && test ! -L "$suite"
grep -q '^# TOTAL: 16$' "$suite"
grep -q '^# PASS:  14$' "$suite"
grep -q '^# XFAIL: 2$' "$suite"
grep -q '^# FAIL:  0$' "$suite"
grep -q '^PASS: test/root/permissions.run$' "$workdir/upstream-tests.log"
lib="$workdir/libacl1_2.4.0-1_amd64.deb"
cli="$workdir/acl_2.4.0-1_amd64.deb"
test -f "$lib" && test ! -L "$lib" && test -f "$cli" && test ! -L "$cli"
test "$(dpkg-deb --field "$lib" Package)" = libacl1
test "$(dpkg-deb --field "$lib" Version)" = 2.4.0-1
test "$(dpkg-deb --field "$lib" Architecture)" = amd64
test "$(dpkg-deb --field "$cli" Package)" = acl
test "$(dpkg-deb --field "$cli" Version)" = 2.4.0-1
test "$(dpkg-deb --field "$cli" Architecture)" = amd64
dpkg --install "$lib" "$cli"
test "$(dpkg-query --show --showformat='${Version}' libacl1)" = 2.4.0-1
test "$(dpkg-query --show --showformat='${Version}' acl)" = 2.4.0-1
readelf -d /lib/x86_64-linux-gnu/libacl.so.1 > "$workdir/libacl-dynamic.txt"
grep -q 'Library soname: \[libacl.so.1\]' "$workdir/libacl-dynamic.txt"
objdump -T /lib/x86_64-linux-gnu/libacl.so.1 > "$workdir/libacl-symbols.txt"
grep -Eq 'acl_(get|set)_file_at' "$workdir/libacl-symbols.txt"
tar --version > "$workdir/tar-version.txt"
mkdir -m 0700 "$workdir/probe" "$workdir/probe/input" "$workdir/probe/output"
printf 'synthetic ACL compatibility fixture\n' > "$workdir/probe/input/file"
setfacl -m u:1000:r "$workdir/probe/input/file"
getfacl -cp "$workdir/probe/input/file" > "$workdir/probe/before.acl"
grep -q '^user:1000:r--$' "$workdir/probe/before.acl"
tar --acls -cf "$workdir/probe/archive.tar" -C "$workdir/probe" input
tar --acls -xf "$workdir/probe/archive.tar" -C "$workdir/probe/output"
cmp "$workdir/probe/input/file" "$workdir/probe/output/input/file"
getfacl -cp "$workdir/probe/output/input/file" > "$workdir/probe/after.acl"
grep -q '^user:1000:r--$' "$workdir/probe/after.acl"
python - "$lib" "$cli" "$workdir" <<'PY'
import hashlib
import json
import pathlib
import sys

lib, cli, work = map(pathlib.Path, sys.argv[1:])
receipt = {
    "schema": "pamolive.acl-source-feasibility.v2",
    "debian_source_sha256": "b987ebbeb3d498794bad29cd65301b77384978493d8765c94dba8bad8fa325b6",
    "packages": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (lib, cli)},
    "synthetic_acl_and_tar_compatibility": True,
    "upstream_test_total": 16,
    "upstream_test_pass": 14,
    "upstream_test_xfail": 2,
    "upstream_test_fail": 0,
    "upstream_test_suite_passed": True,
    "test_shell_restored": True,
    "product_image_built": False,
    "product_scan_passed": False,
    "authorizes_exception": False,
    "release_qualified": False,
}
(work / "feasibility.json").write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
PY
echo 'ACL 2.4.0 source build and bounded synthetic compatibility probe passed.'
