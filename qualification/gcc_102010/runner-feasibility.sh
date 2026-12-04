#!/usr/bin/env bash
# Measurement only. This never builds, installs, or qualifies a GCC package.
set -euo pipefail
[[ "${GITHUB_REPOSITORY:-}" == pamolive/PamOlive-Platform ]] || { echo 'wrong repository' >&2; exit 1; }
[[ -n "${GITHUB_SHA:-}" && -n "${RUNNER_TEMP:-}" && -n "${PAMOLIVE_REPORT:-}" ]] || { echo 'missing CI identity' >&2; exit 1; }
[[ "$(dirname -- "$PAMOLIVE_REPORT")" == "$RUNNER_TEMP" ]] || { echo 'report outside runner temp' >&2; exit 1; }
[[ "$(uname -m)" == x86_64 ]] || { echo 'wrong architecture' >&2; exit 1; }
for tool in nproc awk df unshare; do command -v "$tool" >/dev/null || { echo "missing $tool" >&2; exit 1; }; done
cpus=$(nproc)
mem_kib=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)
disk_kib=$(df -Pk -- "$RUNNER_TEMP" | awk 'NR==2 {print $4}')
[[ "$cpus" =~ ^[0-9]+$ && "$mem_kib" =~ ^[0-9]+$ && "$disk_kib" =~ ^[0-9]+$ ]] || { echo 'invalid resource measurement' >&2; exit 1; }
userns=false
if unshare --user --map-root-user true 2>/dev/null; then userns=true; fi
recipe_envelope=false
if (( cpus >= 16 && mem_kib >= 50331648 && disk_kib >= 188743680 )) && [[ "$userns" == true ]]; then recipe_envelope=true; fi
printf '{"schema":"pamolive.gcc-standard-runner-feasibility/1","revision":"%s","architecture":"amd64","cpus":%s,"mem_available_kib":%s,"disk_available_kib":%s,"unprivileged_userns":%s,"current_recipe_envelope_met":%s,"binary_build_candidate":false,"abi_qualified":false,"consumers_qualified":false,"image_scan_passed":false}\n' \
  "$GITHUB_SHA" "$cpus" "$mem_kib" "$disk_kib" "$userns" "$recipe_envelope" > "$PAMOLIVE_REPORT"
cat -- "$PAMOLIVE_REPORT"