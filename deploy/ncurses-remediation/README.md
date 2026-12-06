# ncurses `infocmp -i` candidate backport

This is a signed-source backport with a qualified **candidate package**, not a
qualified product image or image-scan exception. It targets only
CVE-2025-69720. Debian trixie marks
`ncurses-bin` Essential; neither purging it nor deleting `infocmp` behind dpkg
is an acceptable shortcut.

The public Debian source is `ncurses 6.5+20250216-2`. Its signed `.dsc` has
SHA-256 `00539cc2bc6bb84be1b8a8a5decf606682e14b6f39b76b9aa090e65d2c2d4580`
and was verified with the Debian keyring under signer
`285F2178A82FE496A2E69E103B106E718D6B31AC` (Sven Joachim). The
upstream patch `ncurses-6.5-20251213.patch.gz` has SHA-256
`2f5ddabe050a92d33b1351cb71c3c7cf12e2b6bd495dde0389aae89064412ece`;
its detached signature verified under the key fingerprint
`19882D92DDA4C400C22C0D56CC2AF4472167BE03`, published by Thomas E.
Dickey. Both checks used the isolated public materials directory, not any
PamOlive credential. The pinned source archive and Debian patch archive hashes
are checked by `deploy.ncurses_remediation` against the signed `.dsc`.

The full upstream patch depends on later weekly source state. The preparation
extracts only its two `progs/infocmp.c` changes, rejects any different source
shape or Debian patch that touches that file, and emits a quilt patch, a
synthetic 6.4 KiB terminfo capability, and a receipt. It never uses fuzzy patch
application. The local receipt records `binary_built=false`,
`image_scan_passed=false` and `authorizes_exception=false`.

The synthetic entry defines a short `is1` initializer and a distinct long
`sgr` capability. `infocmp -i` analyzes `is1`, then encounters `sgr` in the
other-capability comparison where the old `buf2` copy is vulnerable. The
[Linux candidate run](https://github.com/pamolive/PamOlive-Platform/actions/runs/47674344862)
shows the exact old binary failing under ASan and the patched binary passing
before the candidate build is accepted.

The old-binary gate checks the complete ASan write report against the exact
4096-byte `buf2` object at line 850 of the pinned source. It does not depend
on `llvm-symbolizer`, which is absent from the confined builder. It rejects
timeouts, a missing summary, a different object or line, and writes within the
buffer. The patched binary must exit successfully without any ASan report.

Source preparation uses `umask 077`. Debian's signed `debian/rules` invokes
`chmod -x` without an explicit user class while packaging examples; GNU chmod
applies the process umask to that form. The package build alone runs under
`umask 022` inside a work directory created as mode 0700, so that Debian's
packaging command can remove all executable bits without widening access to
the public signed inputs or to the runner workspace.

For a disposable Debian trixie builder, first obtain the six pinned files
listed in `deploy.ncurses_remediation.MATERIALS` from the Debian and upstream
archives, and provide trusted keyrings. Install standard ncurses build
dependencies and `clang`, `libclang-rt-dev` (the builder-only ASan runtime),
`gpgv`, `dpkg-dev`, `patch`, `python3`, `timeout` into
that **builder only**. Then run:

```sh
sh deploy/ncurses-remediation/build-debian.sh \
  /public-materials /new-output \
  /usr/share/keyrings/debian-keyring.gpg \
  /usr/share/keyrings/debian-maintainers.gpg \
  /public-materials/ncurses-upstream.gpg
```

The build script rejects inherited `DEB_BUILD_OPTIONS` and
`DEB_BUILD_PROFILES`, fixes `parallel=2`, then asserts the candidate's package,
version, architecture, Essential field, a single regular executable amd64 ELF
`infocmp` payload and stable SHA-256.
It produces a candidate `ncurses-bin` package with a local version and no
installation. To reproduce the bug before correction and confirm the fix, run
the second script in the same disposable Linux builder:

```sh
sh deploy/ncurses-remediation/test-asan.sh \
  /public-materials /new-asan-output \
  /usr/share/keyrings/debian-keyring.gpg \
  /usr/share/keyrings/debian-maintainers.gpg \
  /public-materials/ncurses-upstream.gpg
```

It freshly verifies the signatures, extracts exact Debian source twice,
applies the signed-source hunk only to the new tree, compares source hashes,
compiles both trees with Clang ASan, and demands that `tic` accepts the
synthetic fixture. The old binary must report
`AddressSanitizer: stack-buffer-overflow`; the patched binary must exit zero.
The old ASan report must identify the 6,403-byte write into the 4,096-byte
`buf2` object at line 850 of the pinned source; symbolized stack frames are
not required in the confined builder.

The dedicated `ncurses-infocmp-candidate` GitHub workflow performs these steps
on a disposable `ubuntu-24.04` runner when its preparation files change on a
same-repository PR or by manual dispatch. It downloads only pinned public
source/key material, uses a digest-pinned Debian trixie builder, runs the
candidate build and ASan tests without network in containers limited to two
CPUs, 6 GiB RAM and 256 processes, and retains short-lived evidence. It uploads
the bounded `.deb` as a non-release artifact; it does not publish an image or
mark a scanner finding resolved. The retained 438,880-byte package independently
matches SHA-256 `d2ea7bb3f4a482e5f6162c4d9f9b120615da766952c309799c1416bea5f61090`;
its extracted `infocmp` ELF matches
`06a15e9ba1dfbe0f1223e10292f0220a9d98d3c3577cd27b025e7c15ab275b39`.
The candidate receipt explicitly states
`product_image_built=false`, `image_scan_passed=false`,
`release_qualified=false`, and `authorizes_exception=false`.
On failure, an `always()` step retains only allowlisted synthetic build/ASan
diagnostic files, capped at 1 MiB per file. It never writes a success receipt
unless all preceding qualification steps succeeded.

The builder's apt dependency versions are recorded by `dpkg-query` but are not
version-pinned; the base image digest, signed source material, signer
fingerprints, backport bytes and generated output identities are pinned. The
workflow uses a GitHub hosted Ubuntu runner with Docker, 6 GiB container memory
and space for two ASan source trees plus a Debian package build. The candidate
workflow passed; this proof does not qualify the product image.

The product Dockerfile now contains a separate signed-source rebuild stage.
It requires the output package to match the reviewed SHA-256 and refuses to
install it if the preceding APT upgrade has changed the Debian `ncurses-bin`
version from `6.5+20250216-2`; this prevents a later official fix from being
silently downgraded. After installation, it checks the package version and
`infocmp` ELF hash, then runs `infocmp -i` on synthetic terminfo. This product
build has **not yet passed CI**. Its native/Compose/PostgreSQL/browser suites,
SBOM and exact-image scan must pass before any image can be promoted. The
scanner may still associate CVE-2025-69720 with four ncurses binary packages;
each match requires individual analysis. Any `fixed_by_backport` decision must
be tied to the exact image and signed patch receipt, independently reviewed
and expiring.

Primary sources: [Debian tracker](https://security-tracker.debian.org/tracker/CVE-2025-69720),
[Debian package](https://packages.debian.org/trixie/ncurses-bin),
[upstream changelog](https://invisible-island.net/ncurses/NEWS.html),
[upstream patch](https://invisible-island.net/archives/ncurses/6.5/ncurses-6.5-20251213.patch.gz),
[upstream key](https://invisible-island.net/public/public.html).
