#!/bin/sh
# Acquire pinned public Debian source and keyring for an isolated feasibility test.
set -eu
umask 077
if [ "$#" -ne 1 ]; then
    echo "usage: $0 NEW-MATERIALS-DIR" >&2
    exit 2
fi
target=$1
case "$target" in /*) ;; *) echo "absolute path required" >&2; exit 2 ;; esac
test ! -e "$target" || { echo "target already exists" >&2; exit 2; }
mkdir -m 0700 "$target"
fetch() {
    curl --fail --location --proto '=https' --tlsv1.2 --max-time 120 \
        --retry 2 --retry-delay 2 --silent --show-error \
        --output "$target/$1" "$2"
}
debian=https://deb.debian.org/debian/pool/main/a/acl
fetch 'acl_2.4.0-1.dsc' "$debian/acl_2.4.0-1.dsc"
fetch 'acl_2.4.0.orig.tar.xz' "$debian/acl_2.4.0.orig.tar.xz"
fetch 'acl_2.4.0.orig.tar.xz.asc' "$debian/acl_2.4.0.orig.tar.xz.asc"
fetch 'acl_2.4.0-1.debian.tar.xz' "$debian/acl_2.4.0-1.debian.tar.xz"
fetch 'debian-keyring.deb' \
    'https://deb.debian.org/debian/pool/main/d/debian-keyring/debian-keyring_2025.07.26_all.deb'
(cd "$target" && sha256sum --check <<'HASHES'
b987ebbeb3d498794bad29cd65301b77384978493d8765c94dba8bad8fa325b6  acl_2.4.0-1.dsc
e661131456d2708a01c614a0f400e11d7d1bfaeb6f3e74b75bb980b72f0161a3  acl_2.4.0.orig.tar.xz
5f4f0b9b78821764fe6b88e32aef6ec519628522c211c36706bcb78d6f3f036b  acl_2.4.0.orig.tar.xz.asc
65931c2fb3e821bda67f8d8d72d77e99ac61502748dcdf38b6805fe89339085e  acl_2.4.0-1.debian.tar.xz
b201fc5165cb91c0a8712c9a0fa8dded15729cb25cbe9d5e743986ec9b1256fb  debian-keyring.deb
HASHES
)
mkdir -m 0700 "$target/keyring-extract"
dpkg-deb -x "$target/debian-keyring.deb" "$target/keyring-extract"
gpgv --status-fd 1 \
    --keyring "$target/keyring-extract/usr/share/keyrings/debian-keyring.gpg" \
    --keyring "$target/keyring-extract/usr/share/keyrings/debian-maintainers.gpg" \
    "$target/acl_2.4.0-1.dsc" > "$target/signature-status.txt"
grep -Eq '^\[GNUPG:\] VALIDSIG [0-9A-F]{40,64} ' "$target/signature-status.txt"
echo 'Pinned ACL source and Debian signature verified; no package installed.'
