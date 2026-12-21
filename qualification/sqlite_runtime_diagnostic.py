"""Read-only inventory of SQLite consumers in a disposable product container.

This diagnostic is not a scanner disposition or a release qualification.
"""

import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys

ROOTS = (pathlib.Path('/usr/local'), pathlib.Path('/usr/lib'), pathlib.Path('/opt'))
SONAME = b'libsqlite3.so.0'
MAX_FILES = 50000
MAX_BYTES = 2 * 1024**3
MAX_FILE = 64 * 1024**2
MAX_CANDIDATES = 256


def command(argv, timeout):
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        return {'error': type(error).__name__}
    return {
        'exit_code': result.returncode,
        'stdout': result.stdout[:32000],
        'stderr': result.stderr[:4000],
    }


def candidates():
    files = 0
    bytes_read = 0
    matches = []
    for root in ROOTS:
        for directory, names, filenames in os.walk(root, followlinks=False):
            names.sort()
            filenames.sort()
            for name in filenames:
                path = pathlib.Path(directory) / name
                if path.is_symlink() or not path.is_file():
                    continue
                size = path.stat().st_size
                if size > MAX_FILE:
                    continue
                files += 1
                if files > MAX_FILES or bytes_read + size > MAX_BYTES:
                    raise RuntimeError('sqlite_elf_inventory_budget')
                with path.open('rb') as stream:
                    if stream.read(4) != b'\x7fELF':
                        continue
                    data = stream.read()
                bytes_read += size
                if SONAME in data:
                    matches.append(str(path))
                    if len(matches) > MAX_CANDIDATES:
                        raise RuntimeError('sqlite_elf_candidate_budget')
    return {'regular_files_checked': files, 'elf_bytes_read': bytes_read, 'soname_markers': matches}


def main():
    module = importlib.util.find_spec('_sqlite3')
    stdlib = importlib.util.find_spec('sqlite3')
    result = {
        'schema': 'pamolive.sqlite-runtime-diagnostic/1',
        'diagnostic_only': True,
        'authorizes_exception': False,
        'release_qualified': False,
        'image_config_id': os.environ.get('PAMOLIVE_CONFIG_ID'),
        'package': command(
            ['dpkg-query', '-W', '-f=${Package} ${Version} ${Status}\n', 'libsqlite3-0'], 10
        ),
        'module_path': module.origin if module else None,
        'stdlib_path': stdlib.origin if stdlib else None,
        'cli_path': shutil.which('sqlite3'),
        'apt_purge_simulation': command(['apt-get', '-s', 'purge', 'libsqlite3-0'], 30),
        'inventory': candidates(),
    }
    result['ldd_candidates'] = {
        path: command(['ldd', path], 5)
        for path in result['inventory']['soname_markers']
    }
    json.dump(result, sys.stdout, sort_keys=True)
    sys.stdout.write('\n')


if __name__ == '__main__':
    main()
