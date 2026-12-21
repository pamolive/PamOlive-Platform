# SQLite 3.55 source candidate — isolated qualification

The first qualification at commit `c1b50ee` did not alter the PamOlive product
image or the PR #157 release policy. This branch now carries a separate product
image candidate for `libsqlite3-0` on Debian Trixie amd64. PR #157 remains
unchanged. PostgreSQL remains the application database; Python `_sqlite3` and
`liblastlog2` are native consumers of the shared SQLite library.

The signed Debian Sid source index supplies `sqlite3 3.55.0-1`. The four source
archives are pinned by SHA-256 and checked after APT acquisition. Five upstream
SQLite Git commits are vendored as exact patch files and checked by SHA-256.
The core `src/vdbeapi.c` change is applied before the FTS5 `.c` and `.h`
changes, in upstream order. The seven resulting source files have a second
SHA-256 manifest. The Debian package is
rebuilt on Trixie using Tcl 9.0 instead of the Sid Tcl 9.1 development SDK.
The Debian build enables FTS5 and SESSION and disables amalgamation, so the
patched FTS5 source files are inputs to the library build.

| Upstream commit | Security issue addressed |
| --- | --- |
| `64d79a5962b8ab0dbc77526a41efdc3002c740b6` | Core pointer-copy prerequisite for the FTS5 cursor fix |
| `3504ed01978e059f6cdc1610d91e6ce77b59cd2b` | CVE-2026-152923 |
| `028c36f0c9d947aae67fe00aa37b7464c6596d7a` | CVE-2026-154741 |
| `2e21a28e8d6f579abceae3e995797a866e83356e` | CVE-2026-154740 and CVE-2026-154742 |
| `2f98790dd224128726c92a5771334d50fbab5f3a` | CVE-2026-154739 |

Both attempts of the [initial `u1` source qualification run](https://github.com/pamolive/PamOlive-Platform/actions/runs/50882413280)
passed on separate disposable `ubuntu-24.04` runners. All seven evidence files
were byte-identical across the two builds. The resulting package SHA-256 is
`48d0d9d81dfc6285bc19b89e744bb18ea95675b76713eb265ab2919ce4d1ed80`;
the installed ELF SHA-256 is
`ea8c19763fc1c5274dc694388c2da8b30cc9784608856604f5fa159c4605ed01`.
The `u1` product candidate checked both pins before and after installing the package
and rechecks the library loaded by an unprivileged process in the exact CI
image. The [product CI at `bc3ec28`](https://github.com/pamolive/PamOlive-Platform/actions/runs/50887136218)
passed the exact-image runtime check and PostgreSQL regressions (2,072 passed,
42 skipped). Its image policy scan still rejected the same 37 findings as the
PR #157 baseline (2 Critical and 35 High), including six SQLite High findings.
The scanner does not infer a resolved Debian finding from this locally rebuilt
package. The release gate remains closed.

That `u1` candidate was superseded after the [upstream adversarial run](https://github.com/pamolive/PamOlive-Platform/actions/runs/50896976678)
found `fts5aux-18.1.2` returning a value where upstream expected `no such
cursor`. Review of the upstream commit sequence showed that the FTS5 patch
depends on the preceding core `sqlite3_result_value()` pointer-copy change.
The new source candidate has package revision `3.55.0-1~pamolive13u2`.
Its [first isolated qualification](https://github.com/pamolive/PamOlive-Platform/actions/runs/50901289345)
passed the upstream core and FTS5 tests: `rtreeE` (219), `fts5aux` (123),
`fts5corrupt3` (2,022), `fts5corrupt5` (39), `fts5corruptD` (4),
`fts5misc` (300), `fts5secure` (3,577) and the adapted
`fts5content_154741` fixture (3). The `u2` package SHA-256 is
`70e39f0588442ce7a31ded0078e11c454d75ce832a3b2b724d571ba8d308d655`;
its installed ELF SHA-256 is
`187b9fc12f1f76c151abf7686ea57265405bec6d0ed295d9ec8216eba5841e4f`.
These are now the product pins. The `u1` hashes above are only historical
evidence, not valid pins for `u2`. The second qualification attempt on the
same `u2` source also passed, and all eight evidence files were byte-identical
across the two isolated builds.

The [exact product run at `548dc15`](https://github.com/pamolive/PamOlive-Platform/actions/runs/50903488198)
subsequently passed the source, secret, static, installed-library, and
PostgreSQL stages. The PostgreSQL suite ran 2,072 tests with 42 skips; the
synthetic directory suite ran 145 tests with no skips. Its runtime receipt
confirmed SQLite `3.55.0-1~pamolive13u2`, the package and ELF SHA-256 values
above, and absence of the `sqlite3` CLI. The lock audit exit code was `0`.
The image scan still failed with 37 blockers (2 Critical and 35 High), the
same `(code, source package, CVE)` multiset as the preceding `bc3ec28`
product image. All six SQLite High groups remain untriaged despite the
changed binary. The image configuration digest is
`sha256:60548f66b7078aed6087155142b3286f6f3d7c8db8a33fdb38f7067f2e805b82`.
No release or policy disposition follows from these receipts.

The six SQLite findings in the last complete product scan require separate
disposition. `CVE-2026-119373`, `CVE-2026-119374`, and
`CVE-2026-119379` are described by SQLite as fixed in 3.54.0; the candidate
uses 3.55.0 and exercises FTS5 and SESSION. `CVE-2026-154739` and
`CVE-2026-154740` are addressed by the pinned upstream FTS5 patches and
adversarial test files above. `CVE-2026-119586` concerns piping the SQLite
shell's `.recover` output into another shell; the candidate image refuses an
installed SQLite CLI. This is a technical scope inventory, not an accepted
scanner disposition. The exact-image receipts bind the loaded library and
absence of the CLI; an independent review must assess their scope before any
decision.
The [complete `u1` adversarial run](https://github.com/pamolive/PamOlive-Platform/actions/runs/50899485385)
passed `fts5corrupt3` (2,022 tests), `fts5corrupt5` (39), `fts5corruptD`
(4), `fts5misc` (300), `fts5secure` (3,577) and the adapted
`fts5content_154741` fixture (3). It failed exactly `fts5aux-18.1.2`
within 123 `fts5aux` tests. This is a failing security qualification,
not an accepted deviation. The `u2` run adds the upstream core regression
file `rtreeE.test` as well as that missing source change.

SQLite classifies CVE-2026-119586 as a `.recover` shell issue, outside the
core library. The product runtime check now refuses an installed `sqlite3`
shell package or executable in the usual system paths and `PATH`; the exact
image CI confirms this observation, but an independent scope review remains
necessary. Runtime mounts are outside this image-file check.

The qualification compares a synthetic database written by Trixie's
`3.46.1` with reads and writes by the candidate, checks FTS5 and SESSION,
compares the `_sqlite3` and `liblastlog2` ABI, and records the package and ELF
SHA-256 values. These checks do not admit any scanner finding. The resulting
evidence must be independently reviewed before policy disposition. The source
qualification applied the upstream core and FTS5 test hunks in the test stage
and ran seven upstream test files against the patched source's `testfixture`. The
`fts5content.test` hunk from `028c36f` does not apply to Debian's 3.55.0
preimage and is excluded explicitly. Its two upstream test cases are adapted
unchanged in meaning into a separate Tcl fixture and run with the same
`testfixture`; this avoids silently dropping CVE-2026-154741 coverage. The
test stage did not alter the Debian package recipe or the product image.
No finding is waived by this workflow.

References: [Debian source tracker](https://security-tracker.debian.org/tracker/source-package/sqlite3),
[SQLite CVE scope and fixed versions](https://sqlite.org/cves.html),
[official SQLite Git mirror](https://github.com/sqlite/sqlite).
