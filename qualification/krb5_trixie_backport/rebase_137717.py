"""Rebase only the upstream test registration onto Debian Trixie u2."""

import hashlib
import sys
from pathlib import Path

RAW_SHA256 = "5925feeef3d4fd1e31634792becb236f894c31006c534f39a15ace4033b8d2dd"
OLD_SECTION_SHA256 = "72d70893cb4850597d4bd16447b3885c0d2ba950d4370a0ad375da18b06d72bf"
OUTPUT_SHA256 = "86c4dabcc4bb9b22131c6ab8e5034a76bcc876ec983576a9364cfb7396acd5d4"
START = b"diff --git a/src/tests/Makefile.in b/src/tests/Makefile.in\n"
END = b"diff --git a/src/tests/t_cve-2026-137717.py b/src/tests/t_cve-2026-137717.py\n"
OLD_KDC_COORDINATE = b"@@ -1343,12 +1343,19 @@ check_padata("
NEW_KDC_COORDINATE = b"@@ -1341,12 +1341,19 @@ check_padata("
REPLACEMENT = (
    b"diff --git a/src/tests/Makefile.in b/src/tests/Makefile.in\n"
    b"--- a/src/tests/Makefile.in\n"
    b"+++ b/src/tests/Makefile.in\n"
    b"@@ -171,6 +171,7 @@\n"
    b" \t$(RUNPYTEST) $(srcdir)/t_cve-2013-1417.py $(PYTESTFLAGS)\n"
    b" \t$(RUNPYTEST) $(srcdir)/t_cve-2021-36222.py $(PYTESTFLAGS)\n"
    b" \t$(RUNPYTEST) $(srcdir)/t_cve-2026-107364.py $(PYTESTFLAGS)\n"
    b"+\t$(RUNPYTEST) $(srcdir)/t_cve-2026-137717.py $(PYTESTFLAGS)\n"
    b" \t$(RM) au.log\n"
    b" \t$(RUNPYTEST) $(srcdir)/t_audit.py $(PYTESTFLAGS)\n"
    b" \t$(RUNPYTEST) $(srcdir)/jsonwalker.py -d $(srcdir)/au_dict.json \\\n"
)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def main(source, target):
    raw = Path(source).read_bytes()
    if (sha256(raw) != RAW_SHA256 or raw.count(START) != 1 or raw.count(END) != 1
            or raw.count(OLD_KDC_COORDINATE) != 1):
        raise ValueError("upstream_patch_identity")
    start = raw.index(START)
    end = raw.index(END, start)
    if sha256(raw[start:end]) != OLD_SECTION_SHA256:
        raise ValueError("upstream_test_hunk_changed")
    rebased = (raw[:start] + REPLACEMENT + raw[end:]).replace(
        OLD_KDC_COORDINATE, NEW_KDC_COORDINATE
    )
    if sha256(rebased) != OUTPUT_SHA256:
        raise ValueError("rebased_patch_identity")
    with Path(target).open("xb") as output:
        output.write(rebased)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("source_and_new_target_required")
    main(sys.argv[1], sys.argv[2])
