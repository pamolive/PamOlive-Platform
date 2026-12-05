#!/usr/bin/env bash
# Measurement only. This never builds, installs, or qualifies a GCC package.
set -euo pipefail
[[ "${GITHUB_REPOSITORY:-}" == pamolive/PamOlive-Platform ]] || { echo 'wrong repository' >&2; exit 1; }
[[ -n "${GITHUB_SHA:-}" && -n "${RUNNER_TEMP:-}" && -n "${PAMOLIVE_REPORT:-}" && -n "${PAMOLIVE_DIAGNOSTICS:-}" ]] || { echo 'missing CI identity' >&2; exit 1; }
[[ "$(dirname -- "$PAMOLIVE_REPORT")" == "$RUNNER_TEMP" ]] || { echo 'report outside runner temp' >&2; exit 1; }
[[ "$(dirname -- "$PAMOLIVE_DIAGNOSTICS")" == "$RUNNER_TEMP" ]] || { echo 'diagnostics outside runner temp' >&2; exit 1; }
[[ "$(uname -m)" == x86_64 ]] || { echo 'wrong architecture' >&2; exit 1; }
for tool in nproc awk df unshare python3 stat head; do command -v "$tool" >/dev/null || { echo "missing $tool" >&2; exit 1; }; done
cpus=$(nproc)
mem_kib=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)
disk_kib=$(df -Pk -- "$RUNNER_TEMP" | awk 'NR==2 {print $4}')
[[ "$cpus" =~ ^[0-9]+$ && "$mem_kib" =~ ^[0-9]+$ && "$disk_kib" =~ ^[0-9]+$ ]] || { echo 'invalid resource measurement' >&2; exit 1; }
python3 - > "$PAMOLIVE_DIAGNOSTICS" <<'PY'
import json
import subprocess

process = subprocess.Popen(
    ["unshare", "--user", "--map-root-user", "true"],
    stdout=subprocess.DEVNULL,
    stderr=subprocess.PIPE,
)
captured = bytearray()
truncated = False
while chunk := process.stderr.read(4096):
    remaining = max(0, 256 - len(captured))
    captured.extend(chunk[:remaining])
    truncated |= len(chunk) > remaining
returncode = process.wait()
print(f"unshare_rc={returncode}")
print(f"unshare_stderr_json={json.dumps(captured.decode('utf-8', errors='replace'))}")
print(f"unshare_stderr_truncated={str(truncated).lower()}")
PY
unshare_rc=$(awk -F= '$1 == "unshare_rc" {print $2}' "$PAMOLIVE_DIAGNOSTICS")
[[ "$unshare_rc" =~ ^-?[0-9]+$ ]] || { echo 'invalid unshare result' >&2; exit 1; }
userns=false
if [[ "$unshare_rc" == 0 ]]; then userns=true; fi
{
  printf 'kernel=%s\nuid=%s\ngid=%s\n' "$(uname -r)" "$(id -u)" "$(id -g)"
  if [[ -r "/proc/$$/attr/current" ]]; then printf 'apparmor_profile=%q\n' "$(head -c 256 "/proc/$$/attr/current")"; else printf 'apparmor_profile=missing\n'; fi
  awk '/^NoNewPrivs:|^Seccomp:|^CapEff:/ {print}' "/proc/$$/status"
  for key in kernel/unprivileged_userns_clone user/max_user_namespaces user/max_mnt_namespaces kernel/apparmor_restrict_unprivileged_userns kernel/apparmor_restrict_unprivileged_unconfined; do
    if [[ -r "/proc/sys/$key" ]]; then printf 'sysctl.%s=%s\n' "$key" "$(cat "/proc/sys/$key")"; else printf 'sysctl.%s=missing\n' "$key"; fi
  done
  for tool in newuidmap newgidmap; do
    if command -v "$tool" >/dev/null; then printf '%s_present=true mode=%s\n' "$tool" "$(stat -c %a -- "$(command -v "$tool")")"; else printf '%s_present=false\n' "$tool"; fi
  done
  account=$(id -un)
  if [[ -r /etc/subuid ]] && awk -F: -v u="$account" '$1 == u {found=1} END {exit !found}' /etc/subuid; then printf 'subuid_range_present=true\n'; else printf 'subuid_range_present=false\n'; fi
  if [[ -r /etc/subgid ]] && awk -F: -v u="$account" '$1 == u {found=1} END {exit !found}' /etc/subgid; then printf 'subgid_range_present=true\n'; else printf 'subgid_range_present=false\n'; fi
  printf 'subid_range_note=presence_only_not_mapping_validation\n'
} >> "$PAMOLIVE_DIAGNOSTICS"
recipe_envelope=false
if (( cpus >= 16 && mem_kib >= 50331648 && disk_kib >= 188743680 )) && [[ "$userns" == true ]]; then recipe_envelope=true; fi
printf '{"schema":"pamolive.gcc-standard-runner-feasibility/1","revision":"%s","architecture":"amd64","cpus":%s,"mem_available_kib":%s,"disk_available_kib":%s,"unprivileged_userns":%s,"current_recipe_envelope_met":%s,"binary_build_candidate":false,"abi_qualified":false,"consumers_qualified":false,"image_scan_passed":false}\n' \
  "$GITHUB_SHA" "$cpus" "$mem_kib" "$disk_kib" "$userns" "$recipe_envelope" > "$PAMOLIVE_REPORT"
test -s "$PAMOLIVE_DIAGNOSTICS"
cat -- "$PAMOLIVE_REPORT"
