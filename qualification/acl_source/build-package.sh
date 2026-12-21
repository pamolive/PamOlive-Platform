#!/bin/sh
# Rebuild signed Debian ACL source on Trixie. This stage is never the product.
set -eu
umask 077

if [ "$#" -ne 2 ] || [ "$1" != /materials ] || [ "$2" != /work/acl ]; then
    echo 'expected fixed isolated materials and work directories' >&2
    exit 2
fi
materials=$1
workdir=$2
test ! -e "$workdir"
mkdir -m 0755 "$workdir"

(cd "$materials" && sha256sum --check <<'HASHES'
b987ebbeb3d498794bad29cd65301b77384978493d8765c94dba8bad8fa325b6  acl_2.4.0-1.dsc
e661131456d2708a01c614a0f400e11d7d1bfaeb6f3e74b75bb980b72f0161a3  acl_2.4.0.orig.tar.xz
5f4f0b9b78821764fe6b88e32aef6ec519628522c211c36706bcb78d6f3f036b  acl_2.4.0.orig.tar.xz.asc
65931c2fb3e821bda67f8d8d72d77e99ac61502748dcdf38b6805fe89339085e  acl_2.4.0-1.debian.tar.xz
HASHES
)
keys="$materials/keyring-extract/usr/share/keyrings"
gpgv --status-fd 1 \
    --keyring "$keys/debian-keyring.gpg" \
    --keyring "$keys/debian-maintainers.gpg" \
    "$materials/acl_2.4.0-1.dsc" > "$workdir/signature-status.txt"
grep -Eq '^\[GNUPG:\] VALIDSIG [0-9A-F]{40,64} ' "$workdir/signature-status.txt"

# The upstream suite does not pass in a device-restricted Docker builder:
# its fabricated block device returns EPERM rather than ENXIO and /bin/sh is
# dash rather than bash. The isolated feasibility workflow retains the exact
# 13 pass / 2 xfail / 1 environment-fail result. Product qualification must
# use an appropriate VM for a complete upstream suite.
umask 022
dpkg-source -x "$materials/acl_2.4.0-1.dsc" "$workdir/acl-2.4.0"
(cd "$workdir/acl-2.4.0" && DEB_BUILD_OPTIONS='nocheck parallel=2' \
    DEB_BUILD_PROFILES= dpkg-buildpackage -B -us -uc)

lib="$workdir/libacl1_2.4.0-1_amd64.deb"
cli="$workdir/acl_2.4.0-1_amd64.deb"
test -f "$lib" && test ! -L "$lib" && test -f "$cli" && test ! -L "$cli"
test "$(dpkg-deb --field "$lib" Package)" = libacl1
test "$(dpkg-deb --field "$lib" Version)" = 2.4.0-1
test "$(dpkg-deb --field "$lib" Architecture)" = amd64
echo 'c85883275271abecdeb11843d40a94ce27f546d1467abfc5bee32c05e42236ff  /work/acl/libacl1_2.4.0-1_amd64.deb' | sha256sum --check --status

# The CLI is used only in this disposable builder to test the library and tar.
dpkg --install "$lib" "$cli"
test "$(dpkg-query -W -f='${Version}' libacl1)" = 2.4.0-1
readelf -d /lib/x86_64-linux-gnu/libacl.so.1 | grep -q 'Library soname: \[libacl.so.1\]'
objdump -T /lib/x86_64-linux-gnu/libacl.so.1 | grep -q 'acl_get_file_at'
mkdir -m 0755 "$workdir/probe" "$workdir/probe/input" "$workdir/probe/output"
printf 'synthetic ACL compatibility fixture\n' > "$workdir/probe/input/file"
setfacl -m u:1000:r "$workdir/probe/input/file"
getfacl -cp "$workdir/probe/input/file" | grep -q '^user:1000:r--$'
tar --acls -cf "$workdir/probe/archive.tar" -C "$workdir/probe" input
tar --acls -xf "$workdir/probe/archive.tar" -C "$workdir/probe/output"
cmp "$workdir/probe/input/file" "$workdir/probe/output/input/file"
getfacl -cp "$workdir/probe/output/input/file" | grep -q '^user:1000:r--$'
echo 'Pinned ACL 2.4.0 package rebuilt and synthetic tar compatibility passed.'
