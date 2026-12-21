# Perl `@INC` mount shadow — isolated runtime guard

The exact-image receipt from [run 50903488198](https://github.com/pamolive/PamOlive-Platform/actions/runs/50903488198)
reports `Module::Load` 0.40 loaded from the pinned
`/usr/local/share/perl/5.40.1/Module/Load.pm` file. It also reports
`/etc/perl` as the first `@INC` root. The image archive shows no other
`Module/Load.pm` at the nine observed `@INC` roots. The runtime binding receipt
matches the archive and reports `runtime_mounts_assessed=false` and
`authorizes_exception=false`.

The supervisor checks `/proc/self/mountinfo` before starting children and
rejects mounts shadowing code paths under `/usr`, `/app`, and other protected
roots. `/etc/perl` was absent from that protected list. A synthetic read-only
mount at `/etc/perl`, `/etc/perl/Module`, or
`/etc/perl/Module/Load.pm` was therefore accepted by `check_mounts` before
this correction. Each case failed the adversarial regression with
`RuntimeError not raised`.

The correction adds `/etc/perl` to the protected mount roots. The same three
cases now fail closed with `runtime_shadow_mount`, while the existing 25 pure
runtime-environment tests pass. It does not alter the Debian package, scan
policy, or the two Critical scanner findings for `perl-base`.

The package-level findings still require independent AppSec disposition of
the pinned 0.40 repair, the exact runtime and deployment mount policy, and
any caller-supplied Perl module names. This local synthetic test does not
authorize release or a scanner exception.
