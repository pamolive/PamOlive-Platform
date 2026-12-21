#!/bin/sh
set -eu

case "${1-}" in
  acquire)
    cd /opt/sqlite-source
    mkdir -m 0755 /var/lib/apt/sqlite-source-lists
    chown _apt:root /opt/sqlite-source
    apt-get -c /opt/sqlite-inputs/source-apt.conf update
    apt-get -c /opt/sqlite-inputs/source-apt.conf --download-only source sqlite3=3.55.0-1
    ;;
  toolchain)
    apt-get update
    apt-get install -y --no-install-recommends --no-remove \
      build-essential debhelper autoconf libtool automake pkgconf chrpath lynx fakeroot git libreadline-dev \
      tcl8.6-dev tcl9.0-dev libtommath-dev libicu-dev
    rm -rf /var/lib/apt/lists/*
    ;;
  prepare)
    cd /opt/sqlite-build
    sha256sum --check --strict /opt/sqlite-inputs/source.sha256
    test "$(find . -maxdepth 1 -type f | wc -l)" = 4
    (cd /opt/sqlite-inputs/patches && sha256sum --check --strict ../patches.sha256)
    dpkg-source -x sqlite3_3.55.0-1.dsc tree
    cd tree
    git apply --check --include='src/vdbeapi.c' \
      /opt/sqlite-inputs/patches/64d79a5962b8ab0dbc77526a41efdc3002c740b6.patch
    git apply --whitespace=nowarn --include='src/vdbeapi.c' \
      /opt/sqlite-inputs/patches/64d79a5962b8ab0dbc77526a41efdc3002c740b6.patch
    for patch in \
      3504ed01978e059f6cdc1610d91e6ce77b59cd2b \
      028c36f0c9d947aae67fe00aa37b7464c6596d7a \
      2e21a28e8d6f579abceae3e995797a866e83356e \
      2f98790dd224128726c92a5771334d50fbab5f3a; do
      git apply --check --include='ext/fts5/*.c' --include='ext/fts5/*.h' \
        "/opt/sqlite-inputs/patches/$patch.patch"
      git apply --whitespace=nowarn --include='ext/fts5/*.c' --include='ext/fts5/*.h' \
        "/opt/sqlite-inputs/patches/$patch.patch"
    done
    sha256sum --check --strict /opt/sqlite-inputs/patched-source.sha256
    cd ..
    python -I -B -S /opt/sqlite-inputs/prepare.py tree
    chmod -R u+rwX,go-w /opt/sqlite-build
    chown -R 65534:65534 /opt/sqlite-build
    ;;
  *)
    exit 42
    ;;
esac
