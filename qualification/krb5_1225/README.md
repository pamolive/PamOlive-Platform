# MIT Kerberos 1.22.5 — source candidate, not runtime admission

MIT 1.22.5 contains the upstream fixes for the four Kerberos findings still
reported against PamOlive's Debian 13 runtime libraries. This directory is a
read-only source comparison. The production image still contains
`1.21.3-5+deb13u2`; nothing here changes its binaries or scan policy.

The public tarball and detached signature came from the links on the
[MIT distribution page](https://web.mit.edu/kerberos/dist/). The tarball is
fetched into a temporary CI checkout; it is not committed to this branch.
Its length and SHA-256, and the committed signature's, are pinned in
`source_review.py`. A local GPG
verification in a fresh home returned `VALIDSIG` for
`C4493CB739F4A89F9852CBC20CBA08575F8372DF`, the primary fingerprint
published by MIT. The public key bundle was retained from the earlier
candidate's untrusted keyserver material; GPG reported `TRUST_UNDEFINED`.
That verification binds the archive to the published fingerprint, but does
not establish a personal trust path or complete revocation history.

`python -m unittest qualification.krb5_1225.test_source_review` runs three
N0 tests. The source review reads both archives with the existing bounded
parser, checks their exact byte pins and rejects altered inputs. All ten
previously rebased Debian patches apply by unique exact context to 1.22.5.
Four patch-plan source preimages changed; the old plan's hashes and the
"already upstream" conclusions must be regenerated and reviewed. Context
applicability alone is not functional or ABI qualification.

`packaging_probe.py` checks the pinned Debian `1.22.1-3` packaging archive and
all 16 original patch hashes and series order against the earlier plan. It
measures the new pre/post images for each patch and confirms the additional
keyring test patch applies by exact context. Five prior preimage pins differ
(in four files). Three omitted patches need renewed semantic review: OpenSSL
compatibility, KKDCP certificate host verification, and LDAP bounds handling.
The probe explicitly reports that these semantics, the native build and ABI
have not been admitted.

The separate `krb5-1-22-5-native.yml` workflow builds an experimental Debian
package only after rechecking the MIT signature and packaging inputs. Its
builder uses a pinned Debian 13 base, then runs the source preparation,
fuzz-zero patch application, compile and ABI comparison without network and
without mounting any product volume. Newly generated quilt patches have
exact round-trip checks against the pinned source. Only build receipts and
bounded logs are retained; the candidate `.deb` files stay on the temporary
runner. The baseline ABI in that container is diagnostic and is explicitly
not the PamOlive image baseline. A green native build cannot admit the
candidate into the product or settle the three pending semantic reviews.
The first successful native build and its ABI refusal are recorded in
`native_build_review.md`.

When that strict ABI gate refuses the candidate, a separate diagnostic runs
the pinned synthetic GSS consumer against the uninstalled 1.22.5 libraries.
It verifies the loaded provider bytes, enumerates mechanisms and contacts only
a closed loopback KDC that never grants credentials. Its receipt stays DATA:
passing this one consumer does not restore the missing export, prove all
consumers compatible, or admit the packages into PamOlive.

`.github/workflows/krb5-1-22-5-source.yml` first downloads the one public
archive, checks its pinned bytes, and then verifies its detached signature
on an isolated Linux runner before any archive parsing. GPG uses a fresh home
with automatic key retrieval disabled.
It exports only bounded source/signature receipts, never the source archive or
an installed binary. The packaging receipt is similarly DATA only. The workflow does not modify the product or its release
gate.

Before a product update, this candidate still requires Linux GPG verification,
Debian packaging rebase and build, native tests, export-by-export ABI review,
TLS/GSS/consumer tests, exact-image receipts, PostgreSQL and product
regressions, a fresh scan, and independent AppSec disposition of each CVE.
