#!/usr/bin/env bash
# Negative preflight only: never reaches sbuild or a binary build.
set -euo pipefail

script=qualification/gcc_102010/build-binary.sh
scratch=$(mktemp -d "${RUNNER_TEMP:?}/gcc-build-preflight.XXXXXXXX")
source_dir="$scratch/source"
mkdir -- "$source_dir"
chroot_tar="$scratch/chroot.tar"
printf 'synthetic\n' > "$chroot_tar"
output="$scratch/result"
mkdir -- "$scratch/bin"
cat > "$scratch/bin/sbuild" <<'SBUILD'
#!/usr/bin/env bash
: > "${GCC_SENTINEL:?}"
exit 99
SBUILD
chmod 0755 "$scratch/bin/sbuild"
export GCC_SENTINEL="$scratch/sbuild-invoked"
export PATH="$scratch/bin:$PATH"
export HOME
HOME=$(realpath -e -- "$HOME")

expect_refusal() {
  local reason=$1
  shift
  if "$@" > "$scratch/stdout" 2> "$scratch/stderr"; then
    printf 'unexpected preflight success: %s\n' "$reason" >&2
    exit 1
  fi
  grep -Fxq -- "GCC binary build refused: $reason" "$scratch/stderr"
  test ! -e "$output"
  test ! -e "$source_dir/result"
  test ! -e "$GCC_SENTINEL"
}

expect_refusal 'usage: build-binary.sh SOURCE_DIR UNSHARE_CHROOT_TARBALL NEW_OUTPUT_DIR' \
  env -u TMPDIR bash "$script"
expect_refusal 'inherited Debian build flags' \
  env DEB_BUILD_OPTIONS=nocheck TMPDIR=/tmp bash "$script" "$source_dir" "$chroot_tar" "$output"
expect_refusal 'additional sbuild configuration is forbidden' \
  env SBUILD_CONFIG="$scratch/override" TMPDIR=/tmp bash "$script" "$source_dir" "$chroot_tar" "$output"
expect_refusal 'TMPDIR or HOME is not canonical' \
  env TMPDIR=. bash "$script" "$source_dir" "$chroot_tar" "$output"
expect_refusal 'output overlaps source input' \
  env TMPDIR=/tmp bash "$script" "$source_dir" "$chroot_tar" "$source_dir/result"
printf '%s\n' 'gcc_binary_preflight_negative_cases=5' 'binary_build_executed=false'
