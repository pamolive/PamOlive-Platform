#!/bin/sh
# Acquire only pinned public source and trust material. Run on disposable CI.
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
debian=https://deb.debian.org/debian/pool/main/n/ncurses
upstream=https://invisible-island.net/archives/ncurses/6.5
fetch 'ncurses_6.5+20250216-2.dsc' "$debian/ncurses_6.5+20250216-2.dsc"
fetch 'ncurses_6.5+20250216.orig.tar.gz' "$debian/ncurses_6.5+20250216.orig.tar.gz"
fetch 'ncurses_6.5+20250216.orig.tar.gz.asc' "$debian/ncurses_6.5+20250216.orig.tar.gz.asc"
fetch 'ncurses_6.5+20250216-2.debian.tar.xz' "$debian/ncurses_6.5+20250216-2.debian.tar.xz"
fetch 'ncurses-6.5-20251213.patch.gz' "$upstream/ncurses-6.5-20251213.patch.gz"
fetch 'ncurses-6.5-20251213.patch.gz.asc' "$upstream/ncurses-6.5-20251213.patch.gz.asc"
fetch 'dickey.asc' 'https://invisible-island.net/public/dickey%40invisible-island.net-rsa3072.asc'
fetch 'debian-keyring.deb' 'https://deb.debian.org/debian/pool/main/d/debian-keyring/debian-keyring_2025.07.26_all.deb'
PYTHONPATH="$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)" \
    python - "$target" <<'PY'
import hashlib
import pathlib
import sys
from deploy.ncurses_remediation import verify_material_hashes

target = pathlib.Path(sys.argv[1])
verify_material_hashes(target)
for name, expected in (
    ("dickey.asc", "eec7eccb51a27ae633784d1b1ef42eb775130c782ea51a6c47fa7a901484d6db"),
    ("debian-keyring.deb", "b201fc5165cb91c0a8712c9a0fa8dded15729cb25cbe9d5e743986ec9b1256fb"),
):
    if hashlib.sha256((target / name).read_bytes()).hexdigest() != expected:
        raise SystemExit(f"wrong SHA-256: {name}")
PY
mkdir -m 0700 "$target/keyring-extract"
dpkg-deb -x "$target/debian-keyring.deb" "$target/keyring-extract"
gpg --batch --yes --dearmor --output "$target/ncurses-upstream.gpg" "$target/dickey.asc"
test -s "$target/keyring-extract/usr/share/keyrings/debian-keyring.gpg"
test -s "$target/keyring-extract/usr/share/keyrings/debian-maintainers.gpg"
echo 'Pinned public materials acquired; signatures remain mandatory in every build script.'
