"""Bounded, non-authorizing Perl observation inside an isolated product image."""

import hashlib
import json
import os
import re
import subprocess
from pathlib import Path, PurePosixPath

SCHEMA = "pamolive.perl-module-runtime-observation.v1"
PACKAGES = ("perl-base", "perl-modules-5.40", "perl", "libperl5.40")
MODULE_PATH = "/usr/local/share/perl/5.40.1/Module/Load.pm"
CPAN_META_YAML_PATH = "/usr/local/share/perl/5.40.1/CPAN/Meta/YAML.pm"
INC_SCRIPT = 'for my $root (@INC) { print ref($root) ? "ref\\n" : unpack("H*", $root) . "\\n" }'
MODULE_SCRIPT = (
    'my $ok = eval { require Module::Load; 1 }; '
    'if ($ok) { print "present\\n" } '
    'elsif ($@ =~ /\\ACan\x27t locate Module\\/Load\\.pm in \\@INC/) '
    '{ print "absent\\n" } else { print "indeterminate\\n" }'
)
IDENTITY_SCRIPT = (
    'require Module::Load; '
    'print unpack("H*", $INC{"Module/Load.pm"}), "\\n", $Module::Load::VERSION, "\\n"'
)
CPAN_META_YAML_IDENTITY_SCRIPT = (
    'require CPAN::Meta::YAML; '
    'print unpack("H*", $INC{"CPAN/Meta/YAML.pm"}), "\\n", '
    '$CPAN::Meta::YAML::VERSION, "\\n"'
)


def command(script):
    try:
        completed = subprocess.run(
            ["/usr/bin/perl", "-e", script], capture_output=True, timeout=8,
            env={**os.environ, "LC_ALL": "C"}, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if completed.returncode or len(completed.stdout) > 4096 or len(completed.stderr) > 4096:
        return None
    return completed.stdout


def parse_inc(raw):
    if not isinstance(raw, bytes) or not raw.endswith(b"\n") or len(raw) > 4096:
        return [], False
    paths = []
    for encoded in raw.splitlines():
        if len(paths) >= 16 or len(encoded) > 512:
            return paths, False
        try:
            path = bytes.fromhex(encoded.decode("ascii")).decode("ascii")
        except (UnicodeError, ValueError):
            return paths, False
        parsed = PurePosixPath(path)
        if (not path.startswith("/") or len(path) > 256 or "//" in path or
                ".." in parsed.parts or str(parsed) != path or
                not re.fullmatch(r"/[A-Za-z0-9._+/-]+", path)):
            return paths, False
        paths.append(path)
    return paths, bool(paths) and len(paths) == len(set(paths))


def parse_status(raw):
    if not isinstance(raw, bytes) or len(raw) > 8 * 1024**2:
        return {}, False
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return {}, False
    found = {}
    for paragraph in text.replace("\r\n", "\n").split("\n\n"):
        fields = {}
        for line in paragraph.splitlines():
            if line.startswith((" ", "\t")) or ": " not in line:
                continue
            key, value = line.split(": ", 1)
            if key in fields:
                return {}, False
            fields[key] = value
        name = fields.get("Package")
        if name in PACKAGES:
            version = fields.get("Version", "")
            state = fields.get("Status", "")
            if (name in found or not re.fullmatch(r"[A-Za-z0-9.+:~_-]{1,128}", version)
                    or state not in ("install ok installed", "deinstall ok config-files")):
                return {}, False
            found[name] = {"version": version, "installed": state == "install ok installed"}
    return {name: found.get(name) for name in PACKAGES}, True


def read_identity(raw, expected_path, expected_version):
    if not isinstance(raw, bytes) or len(raw) > 1024:
        return None
    lines = raw.splitlines()
    if len(lines) != 2 or lines[1] != expected_version.encode("ascii"):
        return None
    try:
        path = bytes.fromhex(lines[0].decode("ascii")).decode("ascii")
    except (UnicodeError, ValueError):
        return None
    if path != expected_path:
        return None
    candidate = Path(path)
    try:
        if not candidate.is_file() or candidate.is_symlink() or candidate.stat().st_size > 16384:
            return None
        data = candidate.read_bytes()
    except OSError:
        return None
    if not 0 < len(data) <= 16384:
        return None
    return {"path": path, "version": expected_version,
            "sha256": hashlib.sha256(data).hexdigest()}


def module_identity(raw):
    return read_identity(raw, MODULE_PATH, "0.40")


def cpan_meta_yaml_identity(raw):
    return read_identity(raw, CPAN_META_YAML_PATH, "0.021")


def main():
    perl_env = sorted(name for name in os.environ if name.startswith("PERL"))
    health = not perl_env and command('print "ok\\n"') == b"ok\n"
    inc, inc_complete = parse_inc(command(INC_SCRIPT)) if health else ([], False)
    module_raw = command(MODULE_SCRIPT) if health else None
    module = (module_raw.decode("ascii").strip() if module_raw in
              (b"present\n", b"absent\n", b"indeterminate\n") else "indeterminate")
    identity = module_identity(command(IDENTITY_SCRIPT)) if module == "present" else None
    if module == "present" and identity is None:
        module = "indeterminate"
    cpan_identity = (cpan_meta_yaml_identity(command(CPAN_META_YAML_IDENTITY_SCRIPT))
                     if health else None)
    status_path = Path("/var/lib/dpkg/status")
    try:
        size = status_path.stat().st_size
        raw_status = status_path.read_bytes() if 0 < size <= 8 * 1024**2 else b""
    except OSError:
        raw_status = b""
    packages, status_valid = parse_status(raw_status)
    report = {
        "schema": SCHEMA,
        "perl_health": health,
        "module_load": module,
        "module_load_identity": identity,
        "cpan_meta_yaml_identity": cpan_identity,
        "inc_roots": inc,
        "inc_complete": inc_complete,
        "perl_env_override_names": perl_env,
        "packages": packages,
        "status_valid": status_valid,
        "status_sha256": hashlib.sha256(raw_status).hexdigest() if status_valid else None,
        "runtime_mounts_assessed": False,
        "authorizes_exception": False,
    }
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
