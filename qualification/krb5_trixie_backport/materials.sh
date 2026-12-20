#!/bin/sh
set -eu
umask 022
export LC_ALL=C LANG=C DEBIAN_FRONTEND=noninteractive

inputs=/opt/krb5-inputs
baseline='1.21.3-5+deb13u2'
candidate="$baseline+pamolive2"
packages='libkrb5-3 libk5crypto3 libkrb5support0 libgssapi-krb5-2 libkrb5-dev krb5-multidev libgssrpc4t64 libkadm5clnt-mit12 libkadm5srv-mit12 libkdb5-10t64'

case "${1-}" in
  acquire)
    apt-get -o APT::Get::AllowUnauthenticated=false --download-only source "krb5=$baseline"
    for row in \
      '62196e2b269159a5465f5b8d0ed7cf6f29c3282a mit-62196e2.patch' \
      'cfe13f2edd6af0e88b6f300d3cd87e4f73bc1962 mit-cfe13f2.patch' \
      '944dcae733df88f6941ca9f24085b9bd51c15a18 mit-944dcae.patch' \
      '589c93eb50087520f8533cd3c2b6b05395e954db mit-589c93e.patch' \
      'eddd55a5a49a4c543e584770695a847b16333e4e mit-eddd55a.patch'; do
      set -- $row
      curl --proto '=https' --tlsv1.2 --fail --silent --show-error --max-time 90 \
        --max-filesize 16384 --output "$2" \
        "https://github.com/krb5/krb5/commit/$1.patch"
    done
    sha256sum --check --strict "$inputs/source.sha256"
    test "$(find . -maxdepth 1 -type f | wc -l)" -eq 9
    ;;
  build)
    cd /work
    sha256sum --check --strict "$inputs/source.sha256"
    sha256sum --check --strict "$inputs/test-patch.sha256"
    dpkg-source -x "krb5_$baseline.dsc" tree
    cd tree
    test "$(dpkg-parsechangelog -SVersion)" = "$baseline"
    dpkg-checkbuilddeps -B
    test ! -e src/tests/t_cve-2026-137717.py
    sha256sum --check --strict "$inputs/preimages.sha256"
    python3 -I -B -S "$inputs/rebase_137717.py" /work/mit-cfe13f2.patch /work/mit-cfe13f2-rebased.patch
    for name in mit-62196e2.patch mit-cfe13f2-rebased.patch mit-944dcae.patch mit-589c93e.patch mit-eddd55a.patch; do
      install -m 0444 "/work/$name" "debian/patches/pamolive-$name"
      printf '%s\n' "pamolive-$name" >> debian/patches/series
      QUILT_PATCHES=debian/patches QUILT_PATCH_OPTS='--fuzz=0' quilt push
      grep -Fxq "pamolive-$name" .pc/applied-patches
    done
    sha256sum --check --strict "$inputs/postimages.sha256"

    # Reuse the established test-only compatibility patch after the real
    # builder capability probe. The runtime source stays intact.
    grep -Eq '^Seccomp:[[:space:]]+2$' /proc/self/status
    if keyctl add user pamolive-krb5-backport synthetic @p >/work/probe.out 2>/work/probe.err; then
      exit 42
    else
      test "$?" -eq 1
    fi
    test ! -s /work/probe.out
    test "$(cat /work/probe.err)" = 'add_key: Operation not permitted'
    install -m 0444 "$inputs/krb5-test-keyring-seccomp.patch" \
      debian/patches/pamolive-test-keyring-seccomp.patch
    printf '%s\n' pamolive-test-keyring-seccomp.patch >> debian/patches/series
    QUILT_PATCHES=debian/patches QUILT_PATCH_OPTS='--fuzz=0' quilt push
    grep -Fxq pamolive-test-keyring-seccomp.patch .pc/applied-patches

    printf '%s\n' \
      "krb5 ($candidate) trixie; urgency=high" '' \
      '  * Backport the MIT fixes for CVE-2026-107778, CVE-2026-137717,' \
      '    CVE-2026-144713 and CVE-2026-144714 onto Trixie.' '' \
      ' -- PamOlive Build <pamolive-automation@users.noreply.github.com>  Sun, 20 Dec 2026 18:14:00 +0000' '' \
      > debian/pamolive-changelog
    cat debian/changelog >> debian/pamolive-changelog
    mv debian/pamolive-changelog debian/changelog

    export PYTHON=/usr/bin/python3 DEB_BUILD_OPTIONS=parallel=1
    if ! dpkg-buildpackage -B -us -uc -j1 >/work/debian-build.log 2>&1; then
      tail -n 80 /work/debian-build.log >&2
      exit 1
    fi
    sha256sum --check --strict "$inputs/postimages.sha256"
    (cd /work/tree/build/tests && PYTHONPATH=/work/tree/src/util VALGRIND= \
      timeout 120 /usr/bin/python3 /work/tree/src/tests/t_cve-2026-137717.py -v \
      > /work/cve-137717-test.log 2>&1)
    grep -Fx '*** Success: CVE-2026-137717 regression test' /work/cve-137717-test.log \
      > /work/cve-137717-test.txt
    test "$(wc -l < /work/cve-137717-test.txt)" -eq 1
    grep -F '*** Skipping:' /work/debian-build.log > /work/skipped-tests.txt || test "$?" -eq 1
    cat /work/skipped-tests.txt
    ;;
  baseline)
    apt-get -o APT::Update::Error-Mode=any update
    set --
    for package in $packages; do set -- "$@" "$package=$baseline"; done
    apt-get install -y --no-install-recommends --no-remove build-essential "$@"
    rm -rf /var/lib/apt/lists/*
    ;;
  install)
    set --
    for package in $packages; do
      path="/packages/${package}_${candidate}_amd64.deb"
      test "$(dpkg-deb -f "$path" Package)" = "$package"
      test "$(dpkg-deb -f "$path" Version)" = "$candidate"
      test "$(dpkg-deb -f "$path" Architecture)" = amd64
      set -- "$@" "$path"
      install -m 0444 "$path" "/evidence/$package.deb"
    done
    dpkg --install "$@"
    test -z "$(dpkg --audit)"
    install -m 0444 "/packages/krb5_${candidate}_amd64.buildinfo" /evidence/buildinfo
    install -m 0444 /packages/cve-137717-test.txt /evidence/cve-137717-test.txt
    install -m 0444 /packages/skipped-tests.txt /evidence/skipped-tests.txt
    ;;
  *) exit 42 ;;
esac
