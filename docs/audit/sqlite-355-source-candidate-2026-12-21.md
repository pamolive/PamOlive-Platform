# SQLite 3.55 source candidate — isolated qualification

The first qualification at commit `c1b50ee` did not alter the PamOlive product
image or the PR #157 release policy. This branch now carries a separate product
image candidate for `libsqlite3-0` on Debian Trixie amd64. PR #157 remains
unchanged. PostgreSQL remains the application database; Python `_sqlite3` and
`liblastlog2` are native consumers of the shared SQLite library.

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

Both attempts of the [source qualification run](https://github.com/pamolive/PamOlive-Platform/actions/runs/50882413280)
passed on separate disposable `ubuntu-24.04` runners. All seven evidence files
were byte-identical across the two builds. The resulting package SHA-256 is
`48d0d9d81dfc6285bc19b89e744bb18ea95675b76713eb265ab2919ce4d1ed80`;
the installed ELF SHA-256 is
`ea8c19763fc1c5274dc694388c2da8b30cc9784608856604f5fa159c4605ed01`.
The product candidate checks both pins before and after installing the package
and rechecks the library loaded by an unprivileged process in the exact CI
image. The [product CI at `bc3ec28`](https://github.com/pamolive/PamOlive-Platform/actions/runs/50887136218)
passed the exact-image runtime check and PostgreSQL regressions (2,072 passed,
42 skipped). Its image policy scan still rejected the same 37 findings as the
PR #157 baseline (2 Critical and 35 High), including six SQLite High findings.
The scanner does not infer a resolved Debian finding from this locally rebuilt
package. The release gate remains closed.

SQLite classifies CVE-2026-119586 as a `.recover` shell issue, outside the
core library. The product runtime check now refuses an installed `sqlite3`
shell package or executable in the usual system paths and `PATH`; this still
needs an exact-image CI result and an independent scope review. Runtime mounts
are outside this image-file check.

The qualification compares a synthetic database written by Trixie's
`3.46.1` with reads and writes by the candidate, checks FTS5 and SESSION,
compares the `_sqlite3` and `liblastlog2` ABI, and records the package and ELF
SHA-256 values. These checks do not yet demonstrate that each adversarial
input is rejected or admit any scanner finding. The resulting evidence must
be independently reviewed before policy disposition. A follow-up source
qualification applies the upstream FTS5 test hunks in the test stage and runs
six upstream test files against the patched source's `testfixture`. The
`fts5content.test` hunk from `028c36f` does not apply to Debian's 3.55.0
preimage and is excluded explicitly. Its two upstream test cases are adapted
unchanged in meaning into a separate Tcl fixture and run with the same
`testfixture`; this avoids silently dropping CVE-2026-154741 coverage. The
test stage does not alter the Debian package recipe or the product image.
No finding is waived by this workflow.

References: [Debian source tracker](https://security-tracker.debian.org/tracker/source-package/sqlite3),
[official SQLite Git mirror](https://github.com/sqlite/sqlite).
