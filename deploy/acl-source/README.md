# ACL 2.4.0 product candidate (not release)

This candidate rebuilds Debian `acl 2.4.0-1` for the Trixie product image.
The signed `.dsc`, its three source components and the Debian keyring are
SHA-256 pinned. The source signature is verified before and after transfer to
the offline builder. Only `libacl1` is installed in the runtime image; its
public `.deb` is retained there for exact archive verification. The
package SHA-256 must equal the result of the independent feasibility run
[`50739553739`](https://github.com/pamolive/PamOlive-Platform/actions/runs/50739553739):
`c85883275271abecdeb11843d40a94ce27f546d1467abfc5bee32c05e42236ff`.

The [revised source qualification](https://github.com/pamolive/PamOlive-Platform/actions/runs/50856780844)
built and installed the library in a disposable Trixie container. It checked
the `libacl.so.1` SONAME, the new `_at` symbol, a synthetic ACL round trip,
and `tar --acls` archive and restore. Its upstream suite recorded **14 pass,
2 expected failures, 0 failures**. The test container permits read access to
only a non-existent synthetic block device, temporarily uses Bash for the
fixture's `shopt`, and restores Debian's shell before package checks. This
qualifies the source test in that laboratory; it does not prove that the
product image or every caller is safe.

This candidate also requires the exact product image scan, native ABI and
reverse dependency checks, PostgreSQL and application regressions, and an
independent security review. A passing source build or disappearance of the
two scanner entries alone does not qualify the image.
