# ACL 2.4.0 product candidate (not release)

This isolated branch rebuilds Debian `acl 2.4.0-1` for the Trixie product image.
The signed `.dsc`, its three source components and the Debian keyring are
SHA-256 pinned. The source signature is verified before and after transfer to
the offline builder. Only `libacl1` is copied into the runtime image. The
package SHA-256 must equal the result of the independent feasibility run
[`50739553739`](https://github.com/pamolive/PamOlive-Platform/actions/runs/50739553739):
`c85883275271abecdeb11843d40a94ce27f546d1467abfc5bee32c05e42236ff`.

The feasibility run built and installed the library in a disposable Trixie
container. It checked the `libacl.so.1` SONAME, the new `_at` symbol, a
synthetic ACL round trip, and `tar --acls` archive and restore. Its complete
upstream suite recorded 13 pass, 2 expected failures and 1 environment
failure. That failure has two known mismatches with the test assumptions:
Debian `/bin/sh` lacks `shopt`, and the Docker device cgroup refuses a
fabricated block device with `EPERM` rather than `ENXIO`. The upstream suite
is **not** fully green; a suitable isolated VM is needed before release.

This candidate also requires the exact product image scan, native ABI and
reverse dependency checks, PostgreSQL and application regressions, and an
independent security review. A passing source build or disappearance of the
two scanner entries alone does not qualify the image.
