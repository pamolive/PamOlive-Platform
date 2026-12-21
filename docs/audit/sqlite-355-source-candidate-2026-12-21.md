# SQLite 3.55 source candidate — isolated qualification

This branch does not alter the PamOlive product image or the PR #157 release
policy. It qualifies a prospective replacement for `libsqlite3-0` on Debian
Trixie amd64. PostgreSQL remains the application database; Python `_sqlite3`
and `liblastlog2` are native consumers of the shared SQLite library.

The signed Debian Sid source index supplies `sqlite3 3.55.0-1`. The four source
archives are pinned by SHA-256 and checked after APT acquisition. Four upstream
SQLite Git commits are vendored as exact patch files and checked by SHA-256.
Only their FTS5 `.c` and `.h` changes are applied in upstream order. The six
resulting source files have a second SHA-256 manifest. The Debian package is
rebuilt on Trixie using Tcl 9.0 instead of the Sid Tcl 9.1 development SDK.
The Debian build enables FTS5 and SESSION and disables amalgamation, so the
patched FTS5 source files are inputs to the library build.

| Upstream commit | Security issue addressed |
| --- | --- |
| `3504ed01978e059f6cdc1610d91e6ce77b59cd2b` | CVE-2026-152923 |
| `028c36f0c9d947aae67fe00aa37b7464c6596d7a` | CVE-2026-154741 |
| `2e21a28e8d6f579abceae3e995797a866e83356e` | CVE-2026-154740 and CVE-2026-154742 |
| `2f98790dd224128726c92a5771334d50fbab5f3a` | CVE-2026-154739 |

The qualification compares a synthetic database written by Trixie's
`3.46.1` with reads and writes by the candidate, checks FTS5 and SESSION,
compares the `_sqlite3` and `liblastlog2` ABI, and records the package and ELF
SHA-256 values. This is a feasibility build: it does not yet pin the output
package/ELF into the PamOlive image, demonstrate each exploit is rejected, or
admit any scanner finding. The resulting evidence must be independently
reviewed before product integration and policy disposition. No finding is
waived by this workflow.

References: [Debian source tracker](https://security-tracker.debian.org/tracker/source-package/sqlite3),
[official SQLite Git mirror](https://github.com/sqlite/sqlite).
