#!/usr/bin/env bash
# Candidate packages only. Product gates and the unshare recipe remain separate.
set -euo pipefail
umask 077
ulimit -c 0
[[ "$(id -u)" == 1001 && "$(id -g)" == 1001 ]] || { echo 'wrong build identity' >&2; exit 1; }
[[ "$(dpkg --print-architecture)" == amd64 ]] || { echo 'wrong architecture' >&2; exit 1; }
[[ "$(cat /sys/fs/cgroup/memory.max)" == 12884901888 ]] || { echo 'memory limit absent' >&2; exit 1; }
[[ "$(cat /sys/fs/cgroup/memory.swap.max)" == 0 ]] || { echo 'swap limit absent' >&2; exit 1; }
[[ "$(cat /sys/fs/cgroup/pids.max)" == 4096 ]] || { echo 'pids limit absent' >&2; exit 1; }
[[ "$(cat /sys/fs/cgroup/cpu.max)" == '200000 100000' ]] || { echo 'CPU limit absent' >&2; exit 1; }
[[ -r /source/gcc-14_14.2.0-19+pamolive1.dsc && -w /work && ! -w /source ]] || { echo 'mount permissions' >&2; exit 1; }
for path in /tmp /var/tmp; do
  [[ "$(stat -c '%u:%g:%a' "$path")" == '1001:1001:700' && -w "$path" ]] || { echo 'temporary mount permissions' >&2; exit 1; }
  [[ "$(stat -c '%d' "$path")" == "$(stat -c '%d' /work)" ]] || { echo 'temporary mount backing' >&2; exit 1; }
done
df -B1 /tmp /var/tmp /work
df -i /tmp /var/tmp
cd /source
sha256sum --check --strict <<'SHA256'
caef4e6b6db89cfe1cb45b037f0d9846440523a71845439a724a37e8998ce98c  gcc-14_14.2.0-19+pamolive1.dsc
5d2c1368d2c232279e68d4264b13606eb1eb60d7be2d3d2acb46bd2e0f3e438d  gcc-14_14.2.0-19+pamolive1.debian.tar.xz
e162a5ef3f0077ecae598c6556908d2ab80841532df3398072a96a6df6e6aa29  gcc-14_14.2.0.orig.tar.gz
SHA256
cd /work
dpkg-source --extract /source/gcc-14_14.2.0-19+pamolive1.dsc gcc-14-source
cd gcc-14-source
dpkg-checkbuilddeps -B debian/control
test -z "${DEB_BUILD_OPTIONS:-}" && test -z "${DEB_BUILD_PROFILES:-}" && test -z "${WITHOUT_CHECK:-}" && test -z "${WITHOUT_LANG:-}"
# Only amd64 native packages are candidates for the PamOlive image. Debian's
# supported switches omit unrelated JIT, offload and HPPA64 builds; nocheck is
# intentionally absent so the native GCC/libstdc++ suites still run.
export DEB_BUILD_OPTIONS='nojit nonvptx nogcn nohppa64'
printf 'PAMOLIVE_GCC_BUILD_OPTIONS=%s\n' "$DEB_BUILD_OPTIONS"
export HOME=/work TMPDIR=/tmp
dpkg-buildpackage -B -j2 -us -uc -rfakeroot
