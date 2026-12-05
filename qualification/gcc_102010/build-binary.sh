#!/usr/bin/env bash
# Dedicated ephemeral Linux VM only. Produces candidate Debian binaries, never installs them.
set -euo pipefail

fail() { printf 'GCC binary build refused: %s\n' "$1" >&2; exit 1; }
[[ $# -eq 3 ]] || fail 'usage: build-binary.sh SOURCE_DIR UNSHARE_CHROOT_TARBALL NEW_OUTPUT_DIR'

[[ -z "${DEB_BUILD_OPTIONS:-}" && -z "${DEB_BUILD_PROFILES:-}" ]] || fail 'inherited Debian build flags'
[[ -z "${SBUILD_CONFIG:-}" ]] || fail 'additional sbuild configuration is forbidden'
[[ -n "${TMPDIR:-}" ]] || fail 'TMPDIR must name the dedicated build volume'
[[ -n "${HOME:-}" ]] || fail 'HOME must name the dedicated build volume'
source_dir=$(realpath -e -- "$1")
chroot_tar=$(realpath -e -- "$2")
temp_dir=$(realpath -e -- "$TMPDIR")
home_dir=$(realpath -e -- "$HOME")
[[ "$TMPDIR" == "$temp_dir" && "$HOME" == "$home_dir" ]] || fail 'TMPDIR or HOME is not canonical'
export TMPDIR="$temp_dir"
output_parent=$(realpath -e -- "$(dirname -- "$3")")
output_name=$(basename -- "$3")
[[ "$output_name" != '.' && "$output_name" != '..' && -n "$output_name" ]] || fail 'output name'
output_dir="$output_parent/$output_name"
[[ -d "$source_dir" && -f "$chroot_tar" && ! -L "$2" && -d "$temp_dir" && ! -e "$output_dir" ]] || fail 'input or output path'
case "$output_dir/" in "$source_dir/"*) fail 'output overlaps source input' ;; esac
[[ -w "$temp_dir" && "$(stat -c %u -- "$temp_dir")" == "$(id -u)" ]] || fail 'TMPDIR ownership or write access'
ancestor="$temp_dir"
while [[ "$ancestor" != / ]]; do
  mode=$(stat -c %a -- "$ancestor")
  (( (8#$mode & 1) != 0 )) || fail "TMPDIR ancestor is not world-executable: $ancestor"
  ancestor=$(dirname -- "$ancestor")
done
[[ "$(dpkg --print-architecture)" == amd64 ]] || fail 'host architecture'
for tool in sbuild dpkg-deb sha256sum find sort xargs awk nproc df stat perl realpath; do
  command -v "$tool" >/dev/null || fail "missing $tool"
done

[[ "$(nproc)" -ge 16 ]] || fail 'fewer than 16 CPUs'
jobs=${PAMOLIVE_GCC_JOBS:-8}
[[ "$jobs" =~ ^[0-9]{1,2}$ ]] || fail 'invalid job count'
jobs=$((10#$jobs))
(( jobs >= 1 && jobs <= 16 )) || fail 'invalid job count'
mem_kib=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)
min_mem_kib=$((jobs * 4194304))
if (( min_mem_kib < 50331648 )); then min_mem_kib=50331648; fi
[[ "$mem_kib" =~ ^[0-9]+$ && "$mem_kib" -ge "$min_mem_kib" ]] || fail 'insufficient available RAM'
device=$(stat -c %d -- "$output_parent")
for path in "$source_dir" "$chroot_tar" "$temp_dir" "$home_dir"; do
  [[ "$(stat -c %d -- "$path")" == "$device" ]] || fail "separate build filesystem: $path"
done
disk_kib=$(df -Pk -- "$output_parent" | awk 'NR==2 {print $4}')
[[ "$disk_kib" =~ ^[0-9]+$ && "$disk_kib" -ge 188743680 ]] || fail 'less than 180 GiB free disk'
[[ "$(find "$source_dir" -mindepth 1 -maxdepth 1 | wc -l)" -eq 3 ]] || fail 'source entry count'
for name in gcc-14_14.2.0-19+pamolive1.dsc gcc-14_14.2.0-19+pamolive1.debian.tar.xz gcc-14_14.2.0.orig.tar.gz; do
  [[ -f "$source_dir/$name" && ! -L "$source_dir/$name" ]] || fail "source entry: $name"
done

(
  cd "$source_dir"
  sha256sum --check --strict <<'SHA256'
caef4e6b6db89cfe1cb45b037f0d9846440523a71845439a724a37e8998ce98c  gcc-14_14.2.0-19+pamolive1.dsc
5d2c1368d2c232279e68d4264b13606eb1eb60d7be2d3d2acb46bd2e0f3e438d  gcc-14_14.2.0-19+pamolive1.debian.tar.xz
e162a5ef3f0077ecae598c6556908d2ab80841532df3398072a96a6df6e6aa29  gcc-14_14.2.0.orig.tar.gz
SHA256
)

mkdir -- "$output_dir"
mkdir -p -- "$output_dir/xdg/sbuild"
printf '%s\n' \
  '$unshare_mmdebstrap_auto_create = 0;' \
  '$unshare_tmpdir_template = "$ENV{TMPDIR}/tmp.sbuild.XXXXXXXXXX";' \
  '$build_profiles = "";' \
  '1;' > "$output_dir/xdg/sbuild/config.pl"
perl -c "$output_dir/xdg/sbuild/config.pl" >/dev/null
chroot_hash=$(sha256sum -- "$chroot_tar" | awk '{print $1}')
printf 'chroot_sha256=%s\n' "$chroot_hash"
XDG_CONFIG_HOME="$output_dir/xdg" sbuild \
  --dist=trixie --arch=amd64 --arch-all --build=amd64 --host=amd64 \
  --chroot-mode=unshare --chroot="$chroot_tar" --no-enable-network --jobs="$jobs" \
  --build-dir="$output_dir" \
  "$source_dir/gcc-14_14.2.0-19+pamolive1.dsc"
[[ "$(sha256sum -- "$chroot_tar" | awk '{print $1}')" == "$chroot_hash" ]] || fail 'chroot tarball changed'

version=14.2.0-19+pamolive1
for package in gcc-14-base libgcc-s1 libatomic1 libstdc++6 libgcc-14-dev libstdc++-14-dev; do
  deb="$output_dir/${package}_${version}_amd64.deb"
  [[ -f "$deb" ]] || fail "missing candidate package $package"
  [[ "$(dpkg-deb -f "$deb" Package)" == "$package" ]] || fail "wrong package $package"
  [[ "$(dpkg-deb -f "$deb" Version)" == "$version" ]] || fail "wrong version $package"
  [[ "$(dpkg-deb -f "$deb" Architecture)" == amd64 ]] || fail "wrong architecture $package"
  source_field=$(dpkg-deb -f "$deb" Source)
  [[ "$source_field" == gcc-14 || "$source_field" == "gcc-14 ($version)" ]] || fail "wrong source $package"
  printf '%s\t%s\t%s\n' "$package" "$source_field" "$(dpkg-deb -f "$deb" Depends)" >> "$output_dir/packages.tsv"
done
find "$output_dir" -maxdepth 1 -type f -name '*.buildinfo' | grep -q . || fail 'missing buildinfo'
find "$output_dir" -maxdepth 1 -type f -name '*.changes' | grep -q . || fail 'missing changes'
find "$output_dir" -maxdepth 1 -type f \( -name '*.build' -o -name '*.build.gz' \) | grep -q . || fail 'missing build log'
[[ -z "$(find "$output_dir" -type l -print -quit)" ]] || fail 'symlink in build results'
find "$output_dir" -type f ! -name sha256sums -print0 | sort -z | xargs -0 -r sha256sum > "$output_dir/sha256sums"
printf '%s\n' 'binary_build_candidate=true' 'abi_qualified=false' \
  'consumers_qualified=false' 'image_scan_passed=false'
