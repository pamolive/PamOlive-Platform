# Expat three-advisory source candidate

This document records the original source-only candidate. The three pinned
patches are now wired into the local Debian product build as revision
`2.10.0-1+pamolive3`; see `docs/audit/expat-three-backports-pr111.md`. That
integration has **not** completed native Linux or exact-image qualification.
It does not change `fixed4_admitted`, the image admission policy, or any
scanner gate.

The starting source is the pinned Expat 2.10.0 release archive
(`5466a341f9c692ef7a958a6881311be597f8e1ce345984cf78414f54793dea4c`),
after the two existing local backports. The local patches apply in this order:

| Advisory | Upstream PR and merge | Local patch SHA-256 |
| --- | --- | --- |
| CVE-2026-137992 | [#1537](https://github.com/libexpat/libexpat/pull/1537), `ae1ada35c87169f48202ac37b007c27c92cc5a61` | `9cd6b667103b698b540f58c4fc06ecbc2f47c8e66060bd3793eeeebc3fc0dd85` |
| CVE-2026-141595 | [#1535](https://github.com/libexpat/libexpat/pull/1535), `d6febd894fd9e1df62af203d16bd478f7e7e50b4` | `79f199e93e452c0a0f1b550aa4d1d1d79085814258164dc3001c8ec4a11f7412` |
| CVE-2026-141596 | [#1545](https://github.com/libexpat/libexpat/pull/1545), `c878885fe8fbee8b63ab2d7068be70c83cd7f1b4` | `fb290adc9d38fa50458d5d7b6d15cc499c92d7027bd85d667943dd42ca6c998e` |

The PR diff SHA-256 values and every intermediate source-file preimage and
postimage are pinned in `new_advisory_candidate.py`. The local LF patches are
rebases, not byte-identical upstream diffs. The #1537 and #1535 diffs applied
cleanly to the pinned source. In #1545, only the final `misc_tests.c` test
registration hunk conflicted with the older test-list ending in Expat 2.10.0.
Its two upstream test registrations were inserted after the existing
`test_misc_empty_nonfinal_subparser_parse` registration. The code and test
definitions from #1545 applied without conflict. The complete rebased output
is constrained by exact hashes. On Windows, applying a patch with Git's
default line-ending conversion changed the source bytes; the accepted rebases
were instead generated and checked as exact LF bytes. The two patches whose
unified diffs contained whitespace-only context lines were rendered with zero
context, with explicit counts in every hunk header; every touched source file
still requires its exact preimage and postimage hash, and the final source
bytes are unchanged.

The first native Linux product build found that three upstream tests in #1535
call `XML_Parse_SINGLE_BYTES`, which is not defined by the Expat 2.10.0 test
harness. The rebased patch uses the existing `_XML_Parse_SINGLE_BYTES` helper
for those three calls. That helper retains the `g_chunkSize` streaming matrix,
including one-byte chunks; the test bodies and registrations remain intact.
Only the patch hash, `basic_tests.c` postimage and dependent wide-test pins
change. The source revision alone does not close the native build gate.

The new pure tests check source and patch tampering, order, intermediate
hashes, LF preservation, and unique registration of the upstream regression
cases. They do not execute the C regressions. Independent Linux native builds,
regression/sanitizer runs, ABI checks, Debian package checks, exact image
rebuild, image scan, and policy admission remain required. This work does not
claim that the source archive signature covers the local rebases; the
signature was not reverified in this Windows source-only trial.

No scanner waiver or VEX assertion is justified by this candidate.
