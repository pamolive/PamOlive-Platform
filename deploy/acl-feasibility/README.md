# ACL 2.4.0 source feasibility

This diagnostic rebuilds Debian's signed `acl 2.4.0-1` source in a disposable
Trixie container. It does not change the PamOlive image, publish a package, or
authorize a scanner exception.

The two current findings, `CVE-2026-54369` and `CVE-2026-54370`, are assigned to
`libacl1 2.3.2-2+b1` in the exact PamOlive image. Debian's fixed `2.4.0-1`
introduces `acl_*_at` interfaces and rewrites path traversal. A direct binary
upgrade from Sid is unsuitable without checking Trixie ABI and consumers.

The workflow pins the signed `.dsc`, all three source components and the Debian
keyring. It verifies the signature twice, builds the full source without
network access inside the container, then installs only the candidate packages
inside that disposable container. It checks the `libacl.so.1` SONAME, new
symbols, a synthetic ACL round trip and `tar --acls` archive/restore. Package
hashes and bounded logs are retained for seven days as diagnostic data.

The upstream suite is run separately after the package build. This Docker
laboratory cannot reproduce its expectation that opening a fabricated block
device fails with `ENXIO`: the device cgroup refuses it with `EPERM`. Debian's
default `/bin/sh` also lacks the suite's `shopt` built-in. The diagnostic only
accepts the exact observed result (13 pass, 2 expected failures, 1 environment
failure); it records `upstream_test_suite_passed=false`. A full upstream suite
in a suitable isolated VM remains necessary before considering release.

A passing run demonstrates build and basic compatibility only. It does not
reproduce the symlink race, prove all callers safe, qualify the product image,
or change the 37 scanner blockers. A later product candidate would require
adversarial path tests, complete ABI and reverse dependency checks, an exact
image scan, PostgreSQL and PAM regressions, and independent AppSec review.

Primary sources: [Debian CVE-2026-54369](https://security-tracker.debian.org/tracker/CVE-2026-54369),
[Debian CVE-2026-54370](https://security-tracker.debian.org/tracker/CVE-2026-54370),
[Debian source package](https://packages.debian.org/sid/libacl1).
