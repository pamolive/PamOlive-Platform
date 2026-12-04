"""Fail-closed, offline policy gate for exact qualified-image Grype artifacts.

This verifies evidence consistency; it never invokes Docker, downloads data, or
claims that scanner coverage is exhaustive. Policy exceptions need independent
review and executable archive conditions, not a global scanner ignore list.
"""

import argparse
import base64
import fnmatch
import gzip
import hashlib
import json
import os
import re
import tarfile
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path, PurePosixPath
from urllib.parse import quote, urlsplit

try:
    from deploy import build_recipe, krb5_inventory, native_inventory, qualified_image
except ModuleNotFoundError:
    import build_recipe
    import krb5_inventory
    import native_inventory
    import qualified_image

SCHEMA = "pamolive.image-scan-policy.v1"
TOOL_VERSION = "0.121.3"
TOOL_SHA256 = "e9da18cc1429e786722e32161288103600efffd8e483c90761f90485bd1bec85"
EXPECTED_CONTROL = {("freerdp", "3.15.0", "CVE-2026-45700"),
                    ("guacamole-server", "1.5.5", "CVE-2024-35164")}
SEVERITIES = {"Critical", "High", "Medium", "Low", "Negligible", "Unknown"}
MAX_JSON = 32 * 1024 * 1024
ELF_LINKAGE_BUDGET = 512 * 1024
ELF_INVENTORY_BUDGET = 4 * 1024**2
SHA = re.compile(r"[0-9a-f]{64}\Z")
DISPOSITIONS = {"untriaged", "not_reachable", "fixed_by_backport",
                "not_affected_build", "code_not_present"}
TRIXIE_BACKPORT_COMMITS = {
    "krb5": {
        "CVE-2026-107778": "https://github.com/krb5/krb5/commit/62196e2b269159a5465f5b8d0ed7cf6f29c3282a",
    },
    "openssl": {
        "CVE-2026-88823": "https://github.com/openssl/openssl/commit/159e1de0c448d7b9f09ad768c8e141def4aa1eb4",
        "CVE-2026-107496": "https://github.com/openssl/openssl/commit/a0051cfe699bf5a047bc1c4faef65f80f7987366",
        "CVE-2026-95692": "https://github.com/openssl/openssl/commit/257a3427aa0ef8d9dd2ef5b3e2d1c021a221b116",
        "CVE-2026-95691": "https://github.com/openssl/openssl/commit/f6244675833e097c2429a40d1b206d95385bd42f",
        "CVE-2026-107493": "https://github.com/openssl/openssl/commit/c8f6d04f8e6d40b1bf83334e4a2ec9daf5943a3d",
        "CVE-2026-124709": "https://github.com/openssl/openssl/commit/f3acb0a3328046741479482c51cec815839e1b05",
        "CVE-2026-121482": "https://github.com/openssl/openssl/commit/468c287cf451a834b370b69ab321b8ffdfac23aa",
    },
    "util-linux": {
        "CVE-2026-76642": "https://github.com/util-linux/util-linux/commit/a15c00a9e545aa8b9cf6ec0f888ff6c7b3eaeedc",
        "CVE-2026-78408": "https://github.com/util-linux/util-linux/commit/286dd3ff41526b582ef48830de239dffbaa61f90",
        "CVE-2026-78409": "https://github.com/util-linux/util-linux/commit/ae19f7546ccb038966fc121e287e1a1385ba94bb",
        "CVE-2026-78410": "https://github.com/util-linux/util-linux/commit/9fcb98bf08d9119d07ba3a3c709b1a85e4a1bbcb",
    },
    "glibc": {
        "CVE-2026-84243": "https://github.com/bminor/glibc/commit/03067f3c5e39aec5ec250a44bc1b395a1afd45e8",
    },
}
OPENSSL_DANE_ADVISORY = "CVE-2026-84786"
OPENSSL_DANE_PROPOSAL = "https://github.com/openssl/openssl/pull/33634"
OPENSSL_RELEASE_NOTES = "https://github.com/openssl/openssl/releases/tag/openssl-3.5.10"
OPENSSL_RELEASE_ADVISORIES = {
    "CVE-2026-84786",
    "CVE-2026-88823",
    "CVE-2026-95691",
    "CVE-2026-95692",
    "CVE-2026-107493",
    "CVE-2026-107494",
    "CVE-2026-107496",
    "CVE-2026-121482",
    "CVE-2026-124709",
}
TRIXIE_ABSENT_CODE = {("util-linux", "CVE-2026-78409")}
TRIXIE_BACKPORT_FIELDS = {
    "krb5": "kerberos_receipt_sha256",
    "openssl": "openssl_receipt_sha256",
    "util-linux": "util_linux_receipt_sha256",
    "glibc": "glibc_receipt_sha256",
}
# Scope each CVE catalog to the exact materials and output independently reviewed.
TRIXIE_BACKPORT_PINS = {
    "glibc": {
        "recipe": (
            "patch.sha256", "1ff8695dfafcdf00e946695587f42a6ef1bd171c21ee7c866527df481d7a61dd",
        ),
        "receipt": "17ff8e809479ab52179588a33d037a6f79f76b4ad0ec1357155910c5a908883a",
        "materials": (
            ("upstream.sha256", "6cbfe951468da057a9ac8a4d8bbddb6821ad1dc654e99e9e19402d1b0d61b78b"),
            ("preimage.sha256", "52514b424c171a3ce57f963a3e288bd30729a5ddf6d032ff010c18f13bfd4d5d"),
            (
                "postimage.sha256",
                "4a92193c6588f65e6dca2977a42d50744d09e4bf18ce6c405cf30e3ebcb66380",
            ),
            ("materials.sh", "bb1570c277ac9c183c8c1df96af40a0ebf648a67f2960a21875775311b71bcfd"),
        ),
    },
    "krb5": {
        "recipe": (
            "source.sha256", "337ba110e94364cdcc8fa60fd6598649c21c0dbb349b07307e169eef024e2047",
        ),
        "receipt": "115ba95dff1152115bfbc03d84eed5c30061c7fe72f97038616cd8f8dc3b65b4",
    },
    "openssl": {
        "recipe": (
            "patches.txt", "e3a4ccb061ed8da5772bb647ea4300fd16967b0b54547050af2e8972f64b47b7",
        ),
        "receipt": "b04eb9567f8353f766028862b2482599cb3e2ba95b5060b37c805e758574d6a0",
    },
    "util-linux": {
        "recipe": (
            "patches.sha256", "acf15bf64df75faf2233ba31c84d3d3d80cfcc00054a7eaa53e2998daed1e5d6",
        ),
        "receipt": "3f3f7f7cf518fa613a836699b4f74d753e2b5f0be04e44c45463aa4a78a6ad8c",
        "materials": (
            ("source.sha256", "29450a99fd07c65cd6ea557f1afd97c26a255d6100eda1ca7db591ac6553e8e9"),
            (
                "postimage.sha256",
                "3e48cd44dc1a5c1d92a171267c930867e829ca79176dbd32b94941c65bc1b66c",
            ),
            ("materials.sh", "d3566e370fb1982ef3299714184b437e0a55232ca6eb6881e02fa651641b8a9c"),
        ),
    },
}
OPENSSL_DANE_PINS = {
    "recipe": TRIXIE_BACKPORT_PINS["openssl"]["recipe"],
    "receipt": "2b119889a3882af54f1271306467ec01013c87355b7034f4a7ed409c9c1b78a0",
    "materials": (
        ("dane.patch", "b221dae5fad608ab3a11d3c69108bfa88c57da1878683879e1231290ccf54672"),
        (
            "dane-provenance.json",
            "4ebc5389f7150490c1f90ffe93eda1b0752af5c79a3d19093398f698862693b9",
        ),
        (
            "dane-preimage.sha256",
            "0f6836870e245d5c4e8dae46b6190b22640077e62c0ed39961a83fb130c86dbb",
        ),
        ("postimage.sha256", "b66173afa764c51663168aa35ae6c2f13fc193da2f650173b4580286270e4533"),
        ("materials.sh", "619707bbb1f148369d8dcdc5ddde46841723180b6825fe2ed24edc04ff95cb08"),
    ),
}
SQLITE_FIXES = {
    "CVE-2026-119373": "https://sqlite.org/src/info/a7f8c92f62",
    "CVE-2026-119374": "https://sqlite.org/src/info/9cd4f9e920",
    "CVE-2026-119379": "https://sqlite.org/src/info/3f57024aecea0f3b",
}
SQLITE_VERSION = "3.54.1-2~pamolive13u1"
DPKG_STATUS = "/var/lib/dpkg/status"
ACL_DESCRIPTOR_CONDITION = {"kind": "acl_descriptor_rebuild", "source": "acl"}
ACL_DESCRIPTOR_DISPOSITIONS = {
    "CVE-2026-54369": "fixed_by_backport",
    "CVE-2026-54370": "code_not_present",
}
ACL_DESCRIPTOR_PROOFS = {
    "deploy/acl_path_backport.py":
        "003f89cbb9d90058c93c118153bd1a29bb59ae4119689133b12b94bb8c75b32a",
    "deploy/acl-rebuild/pathname-compatibility-descriptors.patch":
        "da053e109dfaa362c2a8e7d67cbcc6c9fb6fc90b9633d2f349fb1a423cc1f894",
    "deploy/acl-rebuild/source.sha256":
        "732f4add75c88da8c0d712d2143a0f947044032165676e5855847e918a9b8ebe",
}
SQLITE_LIBRARY = "/usr/lib/x86_64-linux-gnu/libsqlite3.so.3.54.1"
SQLITE_ALIAS = "/usr/lib/x86_64-linux-gnu/libsqlite3.so.0"
SQLITE_ELF_SHA256 = "f3efdeb6d18f5168d14511e0aec614f7b84e8daf1c319a77089d58e50d4ff317"
SQLITE_PROOFS = {
    "deploy/sqlite-rebuild/source.sha256":
        "9b50ee9aa60431e26d82a81363efa3b58c28d9186907be235c8d3fe0a2c9b108",
    "deploy/sqlite-rebuild/prepare.py":
        "4b18de2e74206bae527908b2e4a50ef36adef238bcd82a5999ab505fa355813d",
    "deploy/sqlite-rebuild/check_runtime.py":
        "89e0885c7de0cdeb2ff226285d7cc3e96d034515c747f6ab9877311100f862d5",
}
SQLITE_CONDITION = {"kind": "sqlite_rebuild", "sha256": SQLITE_ELF_SHA256}
EXPAT_FIX_STATES = {
    "CVE-2026-113351": "wont-fix",
    "CVE-2026-115506": "wont-fix",
    "CVE-2026-117610": "not-fixed",
    "CVE-2026-118370": "not-fixed",
    "CVE-2026-137992": "not-fixed",
    "CVE-2026-141595": "not-fixed",
    "CVE-2026-141596": "not-fixed",
}
EXPAT_RELEASE_NOTES = "https://github.com/libexpat/libexpat/blob/R_2_10_0/expat/Changes"
EXPAT_BACKPORT_COMMITS = {
    "CVE-2026-137992": (
        "https://github.com/libexpat/libexpat/commit/ae1ada35c87169f48202ac37b007c27c92cc5a61"
    ),
    "CVE-2026-141595": (
        "https://github.com/libexpat/libexpat/commit/d6febd894fd9e1df62af203d16bd478f7e7e50b4"
    ),
    "CVE-2026-141596": (
        "https://github.com/libexpat/libexpat/commit/c878885fe8fbee8b63ab2d7068be70c83cd7f1b4"
    ),
}
EXPAT_MATERIALS = "deploy/expat-remediation/materials.json"
EXPAT_PROOFS = {
    EXPAT_MATERIALS: "ecb33e7e8a7ee486e5602b95ab4f6bcc8a9f29629bb7a10cf7cf982f91ff72ec",
    "deploy/expat-remediation/authenticate.py":
        "ee2fa56b745671af2e2349f663220ed16d1b6389f79c376801eed9bedbd1c803",
    "deploy/expat-remediation/source_audit.py":
        "f30c11e9a32e4278220f608bf8a551f476de08faea89c88d62b7d2c046b87007",
}
EXPAT_CONDITION = {"kind": "expat_rebuild", "sha256": EXPAT_PROOFS[EXPAT_MATERIALS]}
PERL_BASE_PROOFS = {
    ".github/qualification/evidence/perl-base-trixie-module-split.v1.json":
        "a13f83a74d51eba4c220b32d0a1005d39b8852f89967d3bacfa0faacbe8d45f4",
}
DEBCONF_TEXT_SHA256 = {
    f"/usr/share/perl5/Debconf/{name}/Text.pm": digest
    for name, digest in {
        "Element/Dialog": "58f7fd84f1bb43f997ed248b21eceb319be83029d0e92e321e6b359507fa5052",
        "Element/Editor": "2c3949a7aeeea2202c99aa158b269fd8980c2313d96c9559c8efe8c436f8c2b4",
        "Element/Gnome": "04d3e093b9bb5b054a0f6b30c343d7f469106427b3706a6a2f1d66747db04293",
        "Element/Noninteractive":
            "c71f33fce010170d5f914d2dbf15f0e4b7bc1b96b1dde51f26853d5fb31ce7f1",
        "Element/Teletype": "21204c75925e1c4f42eb30f9ad0ffc17ec51e23dd64b5b19e41388be91adf60b",
        "Element/Web": "142e2c3004fb2d0c42e6a0093aabcbf15ebcceba5d1db43de0f69541597faff4",
        "FrontEnd": "e0aac882da15de83d9eb5306d9f0b86f1418821d67924d647e109faafd30855f",
    }.items()
}
PRUNED_RUNTIME = {
    "CVE-2026-82560": {
        "source": "perl",
        "version": "5.40.1-6+deb13u1",
        "packages": ("perl-base",),
        "additional_package_globs": ("perl", "perl-modules-*", "libperl*", "libpod-lators-perl"),
        "disposition": "code_not_present",
        "vendor": "https://github.com/rra/podlators/commit/70510174f69eb54aa6d617bde4e1402cd9b7c61f",
        "proofs": {
            **PERL_BASE_PROOFS,
            ".github/qualification/evidence/perl-debconf-text.v1.json":
                "ff94902c6f16d33ffd79b3994af91403eb0726429aa7228ba97c289fb11ec0c4",
        },
        "forbidden": ("Text.pm", "Text.pmc"),
        "providers": (),
    },
    "CVE-2026-9538": {
        "source": "perl",
        "version": "5.40.1-6+deb13u1",
        "packages": ("perl-base",),
        "additional_package_globs": ("perl", "perl-modules-*", "libperl*", "libarchive-tar-perl"),
        "disposition": "code_not_present",
        "vendor": "https://github.com/jib/archive-tar-new/commit/f9af01426038e29d9578825a0cd3626946ab08c7",
        "proofs": PERL_BASE_PROOFS,
        "forbidden": ("Tar.pm", "Tar.pmc"),
        "providers": (),
    },
    "CVE-2026-54370": {
        "source": "acl",
        "version": "2.4.0-1~pamolive13u1",
        "packages": ("libacl1",),
        "additional_package_globs": ("acl", "acl-udeb", "libacl1-*"),
        "disposition": "code_not_present",
        "vendor": "https://www.openwall.com/lists/oss-security/2026/06/29/1",
        "proofs": {
            "deploy/acl-rebuild/source.sha256":
                "732f4add75c88da8c0d712d2143a0f947044032165676e5855847e918a9b8ebe",
            "deploy/acl-rebuild/package.sha256":
                "881f2edda13164a4e432e458fa142d0340b35ef140428295dde4cc188fbf8be2",
            "deploy/acl-rebuild/materials.sh":
                "d179b0fad4b0727292b2d156e7758a09b70f1d1a4413516083850802bf3bc956",
        },
        "forbidden": ("getfacl*", "setfacl*", "chacl*", "libacl.a"),
        "providers": (
            ("/usr/lib/x86_64-linux-gnu/libacl.so.1.2.2400", ("libacl.so.1",),
             "32d112de5fb4ec3124c7a4b859b738b45e4c4a9db3b3115f167625f082909dd1"),
        ),
    },
    "CVE-2026-107161": {
        "source": "cyrus-sasl2",
        "version": "2.1.28+dfsg1-12~pamolive13u1",
        "packages": ("libsasl2-2", "libsasl2-modules-db"),
        "additional_package_globs": ("libsasl2-*", "sasl2-bin"),
        "disposition": "fixed_by_backport",
        "vendor": "https://bugs.debian.org/1150516",
        "proofs": {
            "deploy/sasl-rebuild/source.sha256":
                "456d596fba6794463d113f1d78a10bb945a22ac1588689aa221eb68ffc4a9e69",
            "deploy/sasl-rebuild/package.sha256":
                "a0c377726ad0bb95f6180d4455affd949a77ed025fd76a20df566b7f7c9a6d20",
            "deploy/sasl-rebuild/materials.sh":
                "6fa8733ecdcdb49e6fdf7959bf5caf7caa2a6c1e98fca06ce1fc8add41887017",
        },
        "forbidden": ("libdigestmd5*", "libsasl2.a"),
        "providers": (
            ("/usr/lib/x86_64-linux-gnu/libsasl2.so.2.0.25", ("libsasl2.so.2",),
             "f915d8cd6cb9e2ba4f69a9a5c9df3f7a355bf3fdef793be75408705bb513599b"),
            ("/usr/lib/x86_64-linux-gnu/sasl2/libsasldb.so.2.0.25",
             ("libsasldb.so.2", "libsasldb.so"),
             "58ecbb6b49dfa9452023a47c615aa43973fe91734a08b46210308aa86be736ea"),
        ),
    },
}
ELF_SET_SCHEMA = "pamolive.elf-set.v1"
NCURSES_CONDITION = {"kind": "ncurses_bin_backport"}
NCURSES_FINDING = "sha256:bc138193eda6df98a18353c620c4ceb8a7dea311db9ecde20063ebc54b833107"
NCURSES_FIX = (
    "https://github.com/ThomasDickey/ncurses-snapshots/commit/6f6db0e8fd14e40096a0ee6f8bdf32dedbd3fc9e"
)
NCURSES_STOCK_VERSION = "6.5+20250216-2"
NCURSES_STOCK_INFOCMP = "934ce418360bd162a188f22310509640f3b0c14a858ec4ec04c25df64f97feb0"
NCURSES_INFOCMP = "/usr/bin/infocmp"
NCURSES_RECEIPT = "/usr/share/pamolive/ncurses-trixie/qualification.json"
NCURSES_RECEIPT_LIMIT = 16 * 1024
NCURSES_PACKAGE_IDENTITIES = {
    "libncursesw6": (NCURSES_STOCK_VERSION, "amd64"),
    "libtinfo6": (NCURSES_STOCK_VERSION, "amd64"),
    "ncurses-base": (NCURSES_STOCK_VERSION, "all"),
    "ncurses-bin": (NCURSES_STOCK_VERSION + "+pamolive1", "amd64"),
}
NCURSES_ELFS = {
    NCURSES_INFOCMP: "06a15e9ba1dfbe0f1223e10292f0220a9d98d3c3577cd27b025e7c15ab275b39",
    "/usr/lib/x86_64-linux-gnu/libncursesw.so.6.5":
        "ea1e3fea29b3d3f35e240f626e5e783885d1d17f7915e7840f2a1542058c154c",
    "/usr/lib/x86_64-linux-gnu/libtinfo.so.6.5":
        "4013e7651ac68f547d8333517def25b2366c97eec7de7f06e105dbf3444ffebf",
}
NCURSES_PROOFS = {
    "deploy/ncurses-trixie-backport/installed.sha256":
        "dbf499bbe607989b4a83ff127620c96b47be7acc1ff4e6a5d316668d0453e112",
    "deploy/ncurses-trixie-backport/materials.sh":
        "6dff5a0d936368e037fa9d5f1f3568f8caa05b65c6ce3c5ecc487e46cca8d282",
    "deploy/ncurses-trixie-backport/package.sha256":
        "cf7ed7960f664682e148e806101252f69e6c785a634b6a5e70100a12c28e1309",
    "deploy/ncurses-trixie-backport/patches.sha256":
        "994eb32cbe8046c48f3591c7cca7d027a1328b882423960f6a0d707fffd4c2dd",
    "deploy/ncurses-trixie-backport/postimage.sha256":
        "4c843882564602f9b2b4f664f3628a0f1936e3cce00ecc0316c6c55d05741cdd",
    "deploy/ncurses-trixie-backport/qualification.json":
        "d41b9ed97ae5261769f3669e7a090a17dab397475e3b0c5c32e356f6ae5fdfcd",
}
NCURSES_RECEIPT_SHA = NCURSES_PROOFS["deploy/ncurses-trixie-backport/qualification.json"]
GCC_VERSION = "14.2.0-19"
GCC_PACKAGES = {"gcc-14-base", "libatomic1", "libgcc-s1", "libstdc++6"}
GCC_LIBRARY = "/usr/lib/x86_64-linux-gnu/libstdc++.so.6.0.33"
GCC_LIBRARY_SHA = "972bb2a18b71140dab0240f8a1f68ab3fb1d56bcd4c4f824a91b70888faf5a00"
GCC_COMMITS = {"not_affected_build": "200183d4ab5d57575f3dfebc6af3baf649910b9e",
               "code_not_present": "aaa8351f4d2e636f9680a1f0a8ebc2f0a60611e6"}
GCC_SOURCES = {
    "icu": {"version": "76.1-4", "archives": {
        "icu_76.1.orig.tar.gz": "dfacb46bfe4747410472ce3e1144bf28a102feeaa4e3875bac9b4c6cf30f4f3e",
        "icu_76.1-4.debian.tar.xz":
            "5f9ff8b3a8e89a01b52c84bfebd35e7825ac561669d24e5a3d5f25d158e4f412"}},
    "apt": {"version": "3.0.4", "archives": {
        "apt_3.0.4.tar.xz": "e853aec49afbe520ebcd4dbcbc98e1c55262c6bf1c119cf43e6aec69752443c6"}},
    "harfbuzz": {"version": "10.2.0-1+deb13u1", "archives": {
        "harfbuzz_10.2.0.orig.tar.xz":
            "620e3468faec2ea8685d32c46a58469b850ef63040b3565cde05959825b48227",
        "harfbuzz_10.2.0-1+deb13u1.debian.tar.xz":
            "7694792ba03256931cbd068b9100d5bcca1d63496434af3c30b56babddd01d90"}},
}


class ScanPolicyError(ValueError):
    """A bounded failure code, without raw scanner/configuration contents."""


class BoundedTarInfo(tarfile.TarInfo):
    """Reject oversized extended metadata before tarfile reads its payload."""

    @classmethod
    def frombuf(cls, buf, encoding, errors):
        return cls._frombuf(buf, encoding, errors)

    @classmethod
    def _frombuf(cls, buf, encoding, errors, **kwargs):
        # Newer patched CPython tarfile bypasses public frombuf internally.
        # Cover both entry points; Python 3.12's original parser has no _frombuf.
        parent = super()
        item = (parent._frombuf(buf, encoding, errors, **kwargs)
                if hasattr(parent, "_frombuf") else parent.frombuf(buf, encoding, errors))
        metadata = {tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.GNUTYPE_LONGNAME,
                    tarfile.GNUTYPE_LONGLINK, tarfile.SOLARIS_XHDTYPE}
        require(item.type != tarfile.GNUTYPE_SPARSE, "archive_sparse_unsupported")
        require(item.type not in metadata or 0 <= item.size <= 65536,
                "archive_extended_metadata_budget")
        return item

    def _unsupported_sparse(self, *args, **kwargs):
        raise ScanPolicyError("archive_sparse_unsupported")

    # PAX sparse maps can otherwise allocate before a returned member is checked.
    _proc_gnusparse_00 = _unsupported_sparse
    _proc_gnusparse_01 = _unsupported_sparse
    _proc_gnusparse_10 = _unsupported_sparse


class ArchiveFacts(tuple):
    """Preserve the existing (names, files) interface, with an optional sentinel."""

    def __new__(cls, names, files, elf_set=None, *, entries=None, contents=None, captured=None,
                layer_digests=None, attributes=None, verified_debconf_text=frozenset(),
                ncurses_stock_seen=None, elf_linkage=None):
        value = super().__new__(cls, (names, files))
        value.elf_set = elf_set
        value.entries = entries
        value.contents = contents
        value.captured = captured
        value.layer_digests = layer_digests
        value.attributes = attributes
        value.verified_debconf_text = verified_debconf_text
        value.ncurses_stock_seen = ncurses_stock_seen
        value.elf_linkage = elf_linkage
        return value

    def __getnewargs__(self):
        return self[0], self[1], self.elf_set


def require(condition, code):
    if not condition:
        raise ScanPolicyError(code)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def fingerprint(value):
    return "sha256:" + hashlib.sha256(canonical(value).encode()).hexdigest()


def hash_file(path, maximum=2 * 1024**3):
    path = Path(path)
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= maximum,
            "artifact_file")
    result = hashlib.sha256()
    with path.open("rb") as stream:
        while block := stream.read(1024 * 1024):
            result.update(block)
    return result.hexdigest()


def pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "duplicate_json_key")
        result[key] = value
    return result


def bounded(value, depth=0, nodes=None):
    nodes = nodes if nodes is not None else [0]
    nodes[0] += 1
    require(depth <= 40 and nodes[0] <= 500000, "json_structure_budget")
    if isinstance(value, dict):
        for item in value.values():
            bounded(item, depth + 1, nodes)
    elif isinstance(value, list):
        for item in value:
            bounded(item, depth + 1, nodes)
    elif isinstance(value, str):
        require(len(value) <= 2 * 1024 * 1024 and "\x00" not in value, "json_string_budget")


def read_json(path, maximum=MAX_JSON):
    path = Path(path)
    require(path.is_file() and not path.is_symlink(), "json_file")
    with path.open("rb") as stream:
        raw = stream.read(maximum + 1)
    require(len(raw) <= maximum, "json_byte_budget")
    value = json.loads(raw, object_pairs_hook=pairs)
    bounded(value)
    return value


def instant(value):
    require(isinstance(value, str) and len(value) <= 40, "timestamp")
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(result.tzinfo is not None, "timestamp_timezone")
    return result.astimezone(UTC)


def validate_report(report, *, expected_from, now):
    require(isinstance(report, dict) and not report.get("error") and not report.get("errors"),
            "scanner_error")
    descriptor = report.get("descriptor", {})
    require(not descriptor.get("error") and not descriptor.get("errors") and
            not report.get("source", {}).get("error"), "scanner_error")
    require(descriptor.get("name") == "grype" and descriptor.get("version") == TOOL_VERSION,
            "scanner_identity")
    scan_time = instant(descriptor.get("timestamp"))
    require(timedelta(minutes=-5) <= now - scan_time <= timedelta(hours=24), "stale_scan")
    config = descriptor.get("configuration", {})
    require(config.get("from") == [expected_from], "scan_source_mode")
    for name in ("ignore", "exclude", "vex-documents", "vex-add"):
        require(config.get(name) == [], "scanner_filter_" + name)
    for name in ("only-fixed", "only-notfixed"):
        require(config.get(name) is False, "scanner_filter_" + name)
    require(config.get("ignore-wontfix") in ("", False) and
            config.get("match-upstream-kernel-headers") is True and
            config.get("include-matcher-suppressions") is True, "scanner_hidden_suppression")
    require(config.get("match", {}).get("stock", {}).get("using-cpes") is True,
            "cpe_matching_disabled")
    require(config.get("externalSources", {}).get("enable") is False, "external_enrichment")
    db_config = config.get("db", {})
    require(db_config.get("auto-update") is False and db_config.get("validate-age") is True
            and db_config.get("validate-by-hash-on-start") is True, "database_validation")
    status = descriptor.get("db", {}).get("status", {})
    require(status.get("valid") is True and re.fullmatch(r"v6\.\d+\.\d+", str(
        status.get("schemaVersion"))) is not None, "database_status")
    built = instant(status.get("built"))
    require(timedelta(minutes=-5) <= now - built <= timedelta(hours=48)
            and built <= scan_time + timedelta(minutes=5), "stale_database")
    matches = report.get("matches")
    require(isinstance(matches, list) and len(matches) <= 50000, "matches_budget")
    # Grype's pinned JSON presenter uses omitempty for an empty ignored list.
    # Explicit null/invalid types still fail; strict config was checked above.
    ignored = report.get("ignoredMatches", [])
    require(isinstance(ignored, list) and len(ignored) <= 50000, "ignored_matches_missing")
    for match in matches:
        require(isinstance(match, dict) and isinstance(match.get("artifact"), dict)
                and isinstance(match.get("vulnerability"), dict), "match_object")
        vulnerability = match["vulnerability"]
        require(vulnerability.get("severity") in SEVERITIES, "unknown_severity")
        require(isinstance(vulnerability.get("id"), str) and
                1 <= len(vulnerability["id"]) <= 100, "vulnerability_identity")
        fix = vulnerability.get("fix", {})
        require(fix.get("state") in ("fixed", "not-fixed", "wont-fix", "unknown") and
                isinstance(fix.get("versions"), list), "fix_metadata")
    return {"schema": status["schemaVersion"], "built": status["built"]}


def high_groups(report, scope):
    groups = {}
    distro = report.get("distro", {})
    for match in report["matches"]:
        vulnerability, artifact = match["vulnerability"], match["artifact"]
        if vulnerability["severity"] != "High":
            continue
        upstreams = artifact.get("upstreams") or [{"name": artifact.get("name")}]
        require(len(upstreams) == 1 and isinstance(upstreams[0].get("name"), str),
                "ambiguous_package_source")
        finding = {"scope": scope, "source_package": upstreams[0]["name"],
                   "vulnerability_id": vulnerability["id"], "severity": "High",
                   "fix_state": vulnerability["fix"]["state"],
                   "namespace": vulnerability.get("namespace", ""),
                   "data_source": vulnerability.get("dataSource", ""),
                   "distro": {key: distro.get(key, "") for key in ("name", "version")}}
        key = canonical(finding)
        group = groups.setdefault(key, {**finding, "packages": []})
        package = {key: artifact.get(key, "") for key in ("name", "version", "type", "purl")}
        require(all(isinstance(value, str) for value in package.values()), "package_identity")
        if package not in group["packages"]:
            group["packages"].append(package)
    result = {}
    for group in groups.values():
        group["packages"].sort(key=canonical)
        result[fingerprint(group)] = group
    return result


def checked_path(value):
    require(isinstance(value, str) and 1 <= len(value) <= 512 and "\\" not in value,
            "condition_path")
    path = PurePosixPath(value)
    require(path.is_absolute() and ".." not in path.parts and str(path) == value,
            "condition_path")
    return value


def elf_set_summary(entries):
    rows = [entries[path] for path in sorted(entries)]
    require(1 <= len(rows) <= 5000, "elf_set_count")
    elf_count = sum(row["type"] == "elf" for row in rows)
    require(elf_count > 0, "elf_set_empty")
    return {"schema": ELF_SET_SCHEMA, "count": len(rows), "elf_count": elf_count,
            "alias_count": len(rows) - elf_count,
            "sha256": hashlib.sha256(canonical({"schema": ELF_SET_SCHEMA,
                                                "entries": rows}).encode()).hexdigest()}


def docker_manifest(outer, *, require_config=False):
    """Validate layer names before TAR lookup, including duplicate/link rejection."""
    # TarFile caches metadata while iterating; bound it BEFORE getmembers or
    # tar_metadata can materialize an attacker-sized list of outer entries.
    for count, _ in enumerate(outer, 1):
        require(count <= 2048, "archive_metadata_budget")
    manifest = json_bytes(qualified_image.tar_metadata(outer, "manifest.json", 262144))
    require(isinstance(manifest, list) and len(manifest) == 1 and
            isinstance(manifest[0], dict), "archive_manifest")
    item = manifest[0]
    layers = item.get("Layers")
    require(isinstance(layers, list) and 1 <= len(layers) <= 128 and
            all(isinstance(name, str) for name in layers) and
            len(set(layers)) == len(layers), "layer_budget")
    config = item.get("Config")
    require(not require_config or isinstance(config, str), "archive_configuration_missing")
    for name in ([config] if config is not None else []) + layers:
        require(isinstance(name, str) and 0 < len(name) <= 512 and
                "\\" not in name and "\0" not in name and
                not PurePosixPath(name).is_absolute() and
                str(PurePosixPath(name)) == name and
                ".." not in PurePosixPath(name).parts, "archive_member_path")
        matches = [member for member in outer.getmembers() if member.name == name]
        require(len(matches) == 1 and matches[0].isfile() and
                0 < matches[0].size <= 2 * 1024**3, "archive_member_identity")
    require(config not in layers and config != "manifest.json" and
            "manifest.json" not in layers, "archive_member_identity")
    return item


def image_diff_ids(config_bytes, layer_count):
    config = json_bytes(config_bytes)
    require(isinstance(config, dict) and config.get("os") == "linux" and
            config.get("architecture") == "amd64", "archive_configuration_platform")
    rootfs = config.get("rootfs")
    require(isinstance(rootfs, dict) and set(rootfs) == {"type", "diff_ids"} and
            rootfs["type"] == "layers", "archive_rootfs")
    diff_ids = rootfs["diff_ids"]
    require(isinstance(diff_ids, list) and len(diff_ids) == layer_count and
            all(isinstance(value, str) and re.fullmatch(r"sha256:[a-f0-9]{64}", value)
                for value in diff_ids) and len(set(diff_ids)) == len(diff_ids),
            "archive_diff_ids")
    return diff_ids


class LayerReader:
    """Hash uncompressed TAR bytes, including padding, under a shared hard budget."""

    def __init__(self, stream, budget):
        self.stream = stream
        self.budget = budget
        self.digest = hashlib.sha256()

    def read(self, size):
        require(type(size) is int and 0 <= size <= 1024**2, "layer_read_budget")
        data = self.stream.read(size)
        self.budget[0] += len(data)
        require(self.budget[0] <= 4 * 1024**3, "layer_stream_budget")
        self.digest.update(data)
        return data


def archive_facts(archive, conditions, *, read_paths=(), expected_diff_ids=None,
                  archive_stream=None, forbidden_elf_sha256=(), reject_cjson_elf=False,
                  attribute_paths=(), capture_elf_set=False, observe_elf_linkage=False):
    """Stream final file/ELF/link identities, without extraction or following links."""
    require(type(reject_cjson_elf) is bool, "archive_cjson_option")
    require(type(capture_elf_set) is bool, "archive_elf_set_option")
    require(type(observe_elf_linkage) is bool, "archive_elf_linkage_option")
    requested = {checked_path(item["path"]) for item in conditions
                 if item.get("kind") in ("elf", "file_sha256")}
    require(isinstance(read_paths, (list, tuple, set)) and len(read_paths) <= 32,
            "archive_read_paths")
    read_paths = {checked_path(name) for name in read_paths}
    ncurses_check = NCURSES_CONDITION in conditions
    ncurses_stock_seen = False if ncurses_check else None
    if any(item.get("kind") in {"sqlite_rebuild", "pruned_debian_runtime", "acl_descriptor_rebuild"}
           for item in conditions):
        read_paths.add(DPKG_STATUS)
    if ncurses_check:
        read_paths.update((DPKG_STATUS, NCURSES_RECEIPT))
    require(len(read_paths) <= 32, "archive_read_paths")
    require(isinstance(attribute_paths, (list, tuple, set)) and len(attribute_paths) <= 32,
            "archive_attribute_paths")
    attribute_paths = {checked_path(name) for name in attribute_paths}
    if ncurses_check:
        attribute_paths.add(NCURSES_INFOCMP)
    require(len(attribute_paths) <= 32, "archive_attribute_paths")
    requested |= read_paths | attribute_paths
    require(isinstance(forbidden_elf_sha256, (tuple, list, set, frozenset))
            and len(forbidden_elf_sha256) <= 16
            and all(isinstance(value, str) and SHA.fullmatch(value)
                    for value in forbidden_elf_sha256), "forbidden_elf_hashes")
    capture_set = (
        capture_elf_set or observe_elf_linkage or reject_cjson_elf or bool(forbidden_elf_sha256)
        or bool(read_paths) or any(item.get("kind") == "elf_set" for item in conditions)
    )
    debconf_text = DEBCONF_TEXT_SHA256 if {
        "kind": "pruned_debian_runtime", "source": "perl"
    } in conditions else {}
    changed_debconf_text = set()
    names, elves, entries = set(), {}, {}
    captured, attributes = {}, {}
    linkage_cache = {}
    # Hardlinks retain bytes even after their original path is removed. Track
    # immutable content snapshots and link groups, never filesystem links.
    contents, link_groups, next_group = {}, {}, 0
    hardlink_dependencies = {}
    ancestors = {str(parent) for path in requested for parent in PurePosixPath(path).parents}
    non_directories = set()

    def masks_current_dependency(path):
        return any(dependency == path or dependency.startswith(path.rstrip("/") + "/")
                   for dependencies in hardlink_dependencies.values()
                   for dependency in dependencies)

    def invalidate(path, *, preserve=()):
        for mapping in (elves, entries, captured, attributes):
            for existing in list(mapping):
                if existing not in preserve and (existing == path or existing.startswith(
                        path.rstrip("/") + "/")):
                    del mapping[existing]
                    hardlink_dependencies.pop(existing, None)
        for existing in list(contents):
            if existing not in preserve and (existing == path or existing.startswith(
                    path.rstrip("/") + "/")):
                group = contents.pop(existing)["group"]
                link_groups[group].discard(existing)
                if not link_groups[group]:
                    del link_groups[group]

    total = count = linkage_size = 0
    stream_budget, layer_digests = [0], []
    with tarfile.open(name=archive if archive_stream is None else None,
                      fileobj=archive_stream, mode="r:", tarinfo=BoundedTarInfo) as outer:
        manifest = docker_manifest(outer)
        layers = manifest["Layers"]
        if "Config" in manifest:
            actual_diff_ids = image_diff_ids(qualified_image.tar_metadata(
                outer, manifest["Config"], 2 * 1024**2), len(layers))
            require(expected_diff_ids is None or expected_diff_ids == actual_diff_ids,
                    "archive_configuration_changed")
            expected_diff_ids = actual_diff_ids
        require(expected_diff_ids is None or len(expected_diff_ids) == len(layers),
                "archive_diff_ids")
        for layer_index, layer in enumerate(layers):
            touched = set()
            hardlink_dependencies = {}
            with outer.extractfile(layer) as stream:
                magic = stream.read(2)
                stream.seek(0)
                decoded = (gzip.GzipFile(fileobj=stream, mode="rb")
                           if magic == b"\x1f\x8b" else stream)
                reader = LayerReader(decoded, stream_budget)
                with tarfile.open(fileobj=reader, mode="r|", tarinfo=BoundedTarInfo) as inner:
                    for member in inner:
                        require(member.sparse is None, "archive_sparse_unsupported")
                        count += 1
                        total += member.size
                        require(0 <= member.size and count <= 100000 and total <= 4 * 1024**3,
                                "layer_content_budget")
                        require("\\" not in member.name and
                                ".." not in PurePosixPath(member.name).parts, "layer_path")
                        normalized = str(PurePosixPath(member.name)).lstrip("/")
                        name = checked_path("/" if normalized == "." else "/" + normalized)
                        names.add(name)
                        expected_text = debconf_text.get(name)
                        if expected_text and (
                            member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE)
                            or member.linkname
                            or member.pax_headers.keys() - {"mtime", "atime", "ctime"}
                        ):
                            changed_debconf_text.add(name)
                        pure = PurePosixPath(name)
                        blocked = any(str(parent) in non_directories for parent in pure.parents)
                        # We do not emulate writes through directory symlinks. Such
                        # archives cannot establish a complete final-ELF sentinel.
                        require(not capture_set or not blocked, "elf_set_ambiguous_ancestor")
                        if pure.name.startswith(".wh."):
                            target = str(pure.parent) if pure.name == ".wh..wh..opq" else str(
                                pure.with_name(pure.name[4:]))
                            # A NEW link cannot read a lower-layer target which
                            # this layer masks. Whiteouts apply before link creation
                            # regardless of TAR order. Old links retain their inode.
                            require(not capture_set or not masks_current_dependency(target),
                                    "elf_set_hardlink_whiteout")
                            # OCI whiteouts hide LOWER layers, independent of TAR
                            # order. New files from this same layer must survive.
                            invalidate(target, preserve=touched)
                            non_directories = {path for path in non_directories
                                if path in touched or not (path == target or path.startswith(
                                    target.rstrip("/") + "/"))}
                            continue
                        touched.add(name)
                        if member.isdir():
                            elves.pop(name, None)
                            entries.pop(name, None)
                            captured.pop(name, None)
                            attributes.pop(name, None)
                            if name in contents:
                                require(not masks_current_dependency(name),
                                        "elf_set_hardlink_replacement")
                                group = contents.pop(name)["group"]
                                link_groups[group].discard(name)
                                if not link_groups[group]:
                                    del link_groups[group]
                            non_directories.discard(name)
                            continue
                        if capture_set and member.isfile() and name in contents:
                            require(len(link_groups[contents[name]["group"]]) == 1,
                                    "elf_set_hardlink_replacement")
                        require(not capture_set or not masks_current_dependency(name),
                                "elf_set_hardlink_replacement")
                        invalidate(name)
                        if capture_set or name in ancestors:
                            non_directories.add(name)
                        if blocked:
                            continue
                        if capture_set and (member.issym() or member.islnk()):
                            require(isinstance(member.linkname, str) and
                                    0 < len(member.linkname) <= 4096 and
                                    "\x00" not in member.linkname and "\\" not in member.linkname,
                                    "elf_set_link")
                            entries[name] = {"path": name, "type": "symlink" if member.issym()
                                             else "hardlink", "target": member.linkname}
                            if member.islnk():
                                require(".." not in PurePosixPath(member.linkname).parts,
                                        "elf_set_hardlink_target")
                                target = checked_path("/" + str(PurePosixPath(
                                    member.linkname)).lstrip("/"))
                                require(target in contents, "elf_set_hardlink_target")
                                record = dict(contents[target])
                                contents[name] = record
                                hardlink_dependencies[name] = (set(hardlink_dependencies.get(
                                    target, ())) if target in touched else {target})
                                link_groups[record["group"]].add(name)
                                entries[name].update({key: record[key]
                                                      for key in ("sha256", "class", "machine")})
                        elif member.isfile() and (capture_set or name in requested):
                            if name in attribute_paths:
                                attributes[name] = {
                                    "mode": member.mode & 0o7777, "uid": member.uid,
                                    "gid": member.gid, "has_capability": any(
                                        key.endswith(".security.capability")
                                        for key in member.pax_headers),
                                }
                            data = inner.extractfile(member)
                            header = data.read(64)
                            is_elf = header[:4] == b"\x7fELF"
                            if capture_set or name in requested or is_elf:
                                require(member.size <= 64 * 1024**2, "elf_budget")
                                sha = hashlib.sha256(header)
                                keep_payload = name in read_paths and not (
                                    ncurses_check and name == NCURSES_RECEIPT
                                    and member.size > NCURSES_RECEIPT_LIMIT
                                )
                                parts = [header] if keep_payload else None
                                keep_linkage = observe_elf_linkage and is_elf
                                elf_payload = (bytearray(header) if keep_linkage
                                               and linkage_size < ELF_LINKAGE_BUDGET else None)
                                # Inspect every physical ELF in every layer, including
                                # copies later hidden by whiteouts. This optional migration
                                # guard never grants a vulnerability policy exception.
                                tail = header
                                if reject_cjson_elf and is_elf:
                                    require(not any(mark in tail for mark in (
                                        b"cJSON_", b"cJSONUtils_")), "cjson_elf_symbol")
                                while block := data.read(1024 * 1024):
                                    sha.update(block)
                                    if reject_cjson_elf and is_elf:
                                        combined = tail + block
                                        require(not any(mark in combined for mark in (
                                            b"cJSON_", b"cJSONUtils_")), "cjson_elf_symbol")
                                        tail = combined[-32:]
                                    if parts is not None:
                                        parts.append(block)
                                    if elf_payload is not None:
                                        elf_payload.extend(block)
                                if expected_text and (
                                    sha.hexdigest() != expected_text
                                    or (member.uid, member.gid, member.mode) != (0, 0, 0o644)
                                ):
                                    changed_debconf_text.add(name)
                                if parts is not None:
                                    captured[name] = b"".join(parts)
                                    require(sum(map(len, captured.values())) <= 128 * 1024**2,
                                            "archive_read_budget")
                                elf_class = ({1: 32, 2: 64}.get(header[4]) if
                                             is_elf and len(header) >= 6 else None)
                                machine = None
                                if name in requested or (capture_set and is_elf):
                                    elves[name] = {"sha256": sha.hexdigest(), "class": elf_class}
                                if capture_set and is_elf:
                                    # Check physical bytes before future overwrite/whiteout.
                                    require(sha.hexdigest() not in forbidden_elf_sha256,
                                            "forbidden_physical_elf")
                                    if ncurses_check and sha.hexdigest() == NCURSES_STOCK_INFOCMP:
                                        ncurses_stock_seen = True
                                    require(len(header) >= 20 and elf_class in (32, 64) and
                                            header[5] in (1, 2), "elf_set_header")
                                    machine = int.from_bytes(header[18:20],
                                        "little" if header[5] == 1 else "big")
                                    entries[name] = {"path": name, "type": "elf",
                                        "class": elf_class, "machine": machine,
                                        "sha256": sha.hexdigest()}
                                if capture_set:
                                    next_group += 1
                                    digest = sha.hexdigest()
                                    contents[name] = {"group": next_group,
                                        "sha256": digest, "class": elf_class,
                                        "machine": machine}
                                    if elf_payload is not None and digest not in linkage_cache:
                                        require(len(elf_payload) == member.size,
                                                "elf_linkage_short_read")
                                        observation = native_inventory.observe_elf_needed(
                                            elf_payload)
                                        # Count the JSON key, separators and value.
                                        value_size = len(canonical(observation))
                                        linkage_size += len(digest) + 4 + value_size
                                        if linkage_size <= ELF_LINKAGE_BUDGET:
                                            linkage_cache[digest] = observation
                                    link_groups[next_group] = {name}
                        require(not capture_set or len(entries) <= 5000, "elf_set_count")
                while reader.read(1024**2):
                    pass
                if decoded is not stream:
                    decoded.close()
                digest = "sha256:" + reader.digest.hexdigest()
                require(expected_diff_ids is None or digest == expected_diff_ids[layer_index],
                        "archive_layer_digest_changed")
                layer_digests.append(digest)
    return ArchiveFacts(names, elves, elf_set_summary(entries) if capture_set else None,
                        entries=entries if capture_set else None,
                        contents={name: {key: item[key] for key in ("sha256", "class", "machine")}
                                  for name, item in contents.items()} if capture_set else None,
                        captured=captured, layer_digests=layer_digests, attributes=attributes,
                        ncurses_stock_seen=ncurses_stock_seen,
                        elf_linkage={item["sha256"]: linkage_cache.get(
                            item["sha256"], {"status": "budget_exceeded"}
                        ) for item in contents.values() if item["class"] is not None}
                        if observe_elf_linkage else None,
                        verified_debconf_text=frozenset(
                            (debconf_text.keys() & names) - changed_debconf_text))




def bound_archive_facts(archive, metadata, conditions, **options):
    """Read config, layers and final digest through the same regular descriptor."""
    from deploy.jansson_image_absence import _regular_input

    with _regular_input(archive, qualified_image.MAX_ARCHIVE_SIZE) as stream:
        with tarfile.open(fileobj=stream, mode="r:", tarinfo=BoundedTarInfo) as outer:
            manifest = docker_manifest(outer, require_config=True)
            config = qualified_image.tar_metadata(outer, manifest["Config"], 2 * 1024**2)
        require("sha256:" + hashlib.sha256(config).hexdigest() == metadata["image_id"],
                "archive_config_identity")
        stream.seek(0)
        facts = archive_facts(
            None, conditions, archive_stream=stream,
            expected_diff_ids=image_diff_ids(config, len(manifest["Layers"])), **options,
        )
        require(qualified_image.archive_hash(None, archive_stream=stream)
                == metadata["archive_sha256"], "archive_checksum")
    return config, facts


def conditions_hold(conditions, facts):
    require(isinstance(conditions, list) and 1 <= len(conditions) <= 32, "conditions_missing")
    names, elves = facts
    for item in conditions:
        kind = item.get("kind")
        if kind == "absent_basename_glob":
            pattern = item.get("pattern")
            require(isinstance(pattern, str) and 1 <= len(pattern) <= 128 and
                    "/" not in pattern and "\\" not in pattern, "condition_pattern")
            if any(fnmatch.fnmatchcase(PurePosixPath(name).name, pattern) for name in names):
                return False
        elif kind == "absent_path_suffix":
            suffix = checked_path(item.get("suffix"))
            if any(name.endswith(suffix) for name in names):
                return False
        elif kind == "elf":
            path = checked_path(item.get("path"))
            require(item.get("class") in (32, 64) and SHA.fullmatch(str(item.get("sha256"))),
                    "condition_elf")
            if elves.get(path) != {"class": item["class"], "sha256": item["sha256"]}:
                return False
        elif kind == "file_sha256":
            path = checked_path(item.get("path"))
            require(SHA.fullmatch(str(item.get("sha256"))), "condition_file")
            if elves.get(path, {}).get("sha256") != item["sha256"]:
                return False
        elif kind == "elf_set":
            require(set(item) == {"kind", "schema", "sha256", "count", "elf_count", "alias_count"}
                    and item.get("schema") == ELF_SET_SCHEMA and
                    SHA.fullmatch(str(item.get("sha256"))) and all(type(item.get(key)) is int
                    for key in ("count", "elf_count", "alias_count")) and
                    1 <= item["count"] <= 5000 and 1 <= item["elf_count"] <= item["count"] and
                    item["alias_count"] >= 0 and item["elf_count"] + item["alias_count"] ==
                    item["count"], "condition_elf_set")
            if getattr(facts, "elf_set", None) != {key: value for key, value in item.items()
                                                  if key != "kind"}:
                return False
        else:
            raise ScanPolicyError("unknown_condition")
    return True


def json_bytes(raw, maximum=2 * 1024**2):
    require(isinstance(raw, bytes) and len(raw) <= maximum, "archive_json_budget")
    value = json.loads(raw, object_pairs_hook=pairs)
    bounded(value)
    return value


def source_coverage(recipe, facts):
    """Exact COPY source bytes and a closed map of generated client assets."""
    roots = {"config", "deploy", "docs", "examples", "integrations", "platform_core",
             "platform_modules", "templates", "tests", "third_party"}
    root_files = {"requirements.lock", "requirements-bootstrap.lock",
                  "requirements-python-runtime-linux.lock", "manage.py",
                  "pyproject.toml", "README.md", "LICENSE", ".env.example"}
    not_copied = {"deploy/check_image_scan_ci.sh"}
    expected = {"/app/" + name: value for name, value in recipe["files"].items()
                if name not in not_copied and (PurePosixPath(name).parts[0] in roots or
                                               name in root_files)}
    expected.update(recipe["generated_assets"])
    require(isinstance(facts.contents, dict) and isinstance(facts.entries, dict),
            "source_archive_capture_missing")
    actual = {name: value["sha256"] for name, value in facts.contents.items()
              if name.startswith("/app/")}
    require(not any(name.startswith("/app/") and item["type"] != "elf"
                    for name, item in facts.entries.items()), "source_archive_alias")
    require(actual == expected, "source_archive_changed")
    return {"source_files": len(expected) - len(recipe["generated_assets"]),
            "generated_assets": dict(recipe["generated_assets"])}


def verify_archive_backport(archive, recipe, repo):
    """Read current proof bytes as data; never execute an image-provided tool."""
    build_recipe.verify(recipe, repo)
    before = hash_file(archive)
    with tarfile.open(archive, mode="r:", tarinfo=BoundedTarInfo) as outer:
        image_config = qualified_image.tar_metadata(outer, docker_manifest(
            outer, require_config=True)["Config"],
                                                    2 * 1024**2)
    first = archive_facts(archive, [], read_paths=[krb5_inventory.MANIFEST_PATH])
    require(krb5_inventory.MANIFEST_PATH in first.captured, "backport_manifest_missing")
    raw_manifest = first.captured[krb5_inventory.MANIFEST_PATH]
    manifest = krb5_inventory.validate_manifest(json_bytes(raw_manifest))
    provenance = manifest["provenance"]
    rules = recipe["backport"]
    require(manifest["baseline"] == rules["baseline"] and
            sorted(provenance["evidence"]) == rules["proof_names"] and
            provenance["test_outputs"] == rules["test_outputs"] and
            provenance["apt_chain"] == rules["apt_chain"] and
            all(provenance["evidence"].get(name) == sha
                for name, sha in rules["fixed_evidence"].items()), "backport_recipe_changed")
    prefix = krb5_inventory.PREFIX + "/"
    names = {krb5_inventory.MANIFEST_PATH, prefix + "provenance.json", "/var/lib/dpkg/status"}
    names.update(prefix + krb5_inventory.evidence_name(name) for name in provenance["evidence"])
    names.update(item["path"] for item in manifest["libraries"])
    facts = archive_facts(archive, [], read_paths=sorted(names))
    require(names == set(facts.captured) and facts.captured[krb5_inventory.MANIFEST_PATH] ==
            raw_manifest and hash_file(archive) == before, "backport_archive_changed")
    raw_provenance = facts.captured[prefix + "provenance.json"]
    require(json_bytes(raw_provenance) == provenance and
            hashlib.sha256(raw_provenance).hexdigest() == manifest["provenance_sha256"],
            "backport_provenance_changed")
    files = {name: facts.captured[prefix + name] for name in provenance["evidence"]}
    require(all(hashlib.sha256(raw).hexdigest() == provenance["evidence"][name]
                for name, raw in files.items()), "backport_evidence_changed")
    require(json_bytes(files["baseline.json"]) == manifest["baseline"], "backport_baseline_changed")
    outputs = provenance["test_outputs"]
    require(json_bytes(files[outputs["asn1"]]) == manifest["asn1"] and
            json_bytes(files[outputs["debian"]]) == manifest["debian_tests"] and
            all(json_bytes(files[outputs[phase]]) == manifest["asn1"][phase]
                for phase in ("before", "after")) and all(
            manifest["asn1"][phase]["harness_sha256"] == provenance["evidence"][outputs["harness"]]
                for phase in ("before", "after")), "backport_test_binding")
    krb5_inventory.validate_chain(provenance, files)
    krb5_inventory.validate_debian_tests(manifest["debian_tests"], provenance)
    krb5_inventory.validate_capability_files(manifest["debian_tests"], provenance, files)
    for name in ("baseline-build.log", "debian-build.log"):
        require(name in files, "backport_log_missing")
        text = files[name].decode("utf8")
        require(not re.search(r"(?m)^(?:FAIL:|FAILED\b|make(?:\[\d+\])?: \*\*\*|"
                              r"Tests failed|[1-9][0-9]* tests failed)", text),
                "backport_log_failure")
        require("destest: 171 tests passed successfully" in text and
                "create-stamp debian/debhelper-build-stamp" in text,
                "backport_log_incomplete")
    require("dpkg-buildpackage: info: binary-only upload (no source included)" in
            files["debian-build.log"].decode("utf8"), "backport_package_log_incomplete")
    installed = {}
    status = facts.captured["/var/lib/dpkg/status"].decode().replace("\r\n", "\n")
    for paragraph in status.split("\n\n"):
        fields = {}
        for line in paragraph.splitlines():
            if ": " in line and not line.startswith((" ", "\t")):
                key, value = line.split(": ", 1)
                require(key not in fields, "backport_dpkg_duplicate")
                fields[key] = value
        name = fields.get("Package")
        if name in krb5_inventory.LIBRARIES:
            require(name not in installed and fields.get("Status") == "install ok installed" and
                    fields.get("Architecture") == "amd64", "backport_dpkg_identity")
            installed[name] = fields.get("Version")
    require(installed == manifest["packages"], "backport_dpkg_changed")
    for item in manifest["libraries"]:
        data = facts.captured[item["path"]]
        abi = krb5_inventory.elf_abi(data)
        require(hashlib.sha256(data).hexdigest() == item["sha256"] and
                all(item[key] == value for key, value in abi.items()), "backport_elf_changed")
    coverage = source_coverage(recipe, facts)
    build_recipe.verify(recipe, repo)
    return facts, {"schema": "pamolive.archive-backport-verification.v1", "verified": True,
        "archive_sha256": before, "recipe_content_sha256": build_recipe.sha(
            build_recipe.canonical(recipe).encode()),
        "image_config_id": "sha256:" + hashlib.sha256(image_config).hexdigest(),
        "manifest_sha256": hashlib.sha256(raw_manifest).hexdigest(),
        "layer_diff_ids": facts.layer_digests,
        "conditions": krb5_inventory.archive_conditions(manifest), "elf_set": facts.elf_set,
        "libraries": manifest["libraries"], "source_coverage": coverage,
        "debian_test_status": manifest["debian_tests"]["status"],
        "cryptographic_build_attestation_verified": False, "build_verified": False,
        "trust_basis": "reviewed verifier/workflow/runner; gpgv status is a build claim",
        "compilation_proof": False}


def recipe_artifact(entry, *, proofs, repo, archive, cache):
    proof = entry.get("build_recipe")
    require(isinstance(proof, dict) and proof in proofs, "build_recipe_evidence")
    require(archive is not None, "build_recipe_archive_required")
    key = proof["sha256"]
    if key not in cache:
        recipe = build_recipe.read_json(repo / proof["path"])
        require(hash_file(repo / proof["path"], 2 * 1024**2) == key, "build_recipe_changed")
        facts, report = verify_archive_backport(archive, recipe, repo)
        cache[key] = (recipe, facts, report)
    # Offline consistency is deliberately not a build authority. No trusted
    # materials/attestation verifier exists yet; even supplied True flags or a
    # populated cache cannot authorize this experimental policy path.
    raise ScanPolicyError("recipe_build_authority_unavailable")


def elf_delta(recipe, facts):
    """Only four verified C output hashes may differ; aliases stay byte-exact."""
    reference = {item["path"]: item for item in recipe["elf_reference"]}
    current = facts.entries
    require(isinstance(current, dict) and set(reference) == set(current), "gcc_delta_paths")
    permitted = {"/usr/lib/x86_64-linux-gnu/" + name
                 for name, _ in krb5_inventory.LIBRARIES.values()}
    for path, original in reference.items():
        actual = current[path]
        if path in permitted:
            require({key: value for key, value in original.items() if key != "sha256"} ==
                    {key: value for key, value in actual.items() if key != "sha256"},
                    "gcc_delta_kerberos_type")
        else:
            require(original == actual, "gcc_delta_unreviewed_change")
    return True


def gcc_conditions(entry, finding, *, proofs, repo):
    """Two finite reviewed GCC justifications; never a package-wide waiver."""
    disposition = entry["disposition"]
    cve = "CVE-2026-95619" if disposition == "not_affected_build" else "CVE-2026-102010"
    require(finding.get("scope") == "os" and finding.get("source_package") == "gcc-14" and
            finding.get("vulnerability_id") == cve and finding.get("distro", {}).get("name") ==
            "debian" and finding.get("packages") and all(item.get("name") in
            GCC_PACKAGES and item.get("version") == GCC_VERSION and
            item.get("type") == "deb" for item in finding["packages"]), "gcc_finding_scope")
    proof = entry.get("gcc_evidence")
    require(isinstance(proof, dict) and proof in proofs, "gcc_evidence_missing")
    evidence = read_json(repo / proof["path"], 2 * 1024**2)
    require(evidence.get("schema") == "pamolive.gcc-finding-evidence.v1" and
            evidence.get("source_version") == GCC_VERSION and
            evidence.get("vulnerability_id") == cve and
            evidence.get("upstream_commit") == GCC_COMMITS[disposition], "gcc_evidence_identity")
    upstream = "https://github.com/gcc-mirror/gcc/commit/" + GCC_COMMITS[disposition]
    require(any(value in (upstream, upstream + ".patch") for value in entry["vendor_evidence"]),
            "gcc_primary_evidence")
    if disposition == "not_affected_build":
        require(evidence.get("justification") == "posix_memalign_implementation" and
                evidence.get("platform") == "linux/amd64" and evidence.get("function") ==
                {"name": "_ZnwmSt11align_val_t", "size": 125,
                 "allocation_backend": "posix_memalign"} and evidence.get("library") ==
                {"path": GCC_LIBRARY, "class": 64, "sha256": GCC_LIBRARY_SHA},
                "gcc_build_proof")
        return [{"kind": "elf", "path": GCC_LIBRARY, "class": 64, "sha256": GCC_LIBRARY_SHA}]
    require(evidence.get("justification") == "gnu_pbds_binary_heap_erase_if_not_instantiated" and
            evidence.get("template") == "__gnu_pbds::priority_queue<binary_heap_tag>::erase_if" and
            evidence.get("sources") == GCC_SOURCES and evidence.get("reviewed_files") == 7112 and
            type(evidence.get("affected_type_uses")) is int and
            evidence["affected_type_uses"] == 0, "gcc_source_proof")
    consumers = evidence.get("consumers")
    require(isinstance(consumers, list) and len(consumers) == 27 and
            len({item.get("path") for item in consumers}) == 27 and
            Counter(item.get("source_package") for item in consumers) ==
            {"icu": 6, "apt": 20, "harfbuzz": 1},
            "gcc_consumer_set")
    conditions = []
    for item in consumers:
        path = checked_path(item.get("path"))
        require(path.startswith(("/usr/bin/", "/usr/lib/")) and item.get("class") == 64 and
                SHA.fullmatch(str(item.get("sha256"))), "gcc_consumer_identity")
        conditions.append({"kind": "elf", "path": path, "class": 64, "sha256": item["sha256"]})
    sentinel = evidence.get("elf_set")
    require(isinstance(sentinel, dict) and set(sentinel) ==
            {"schema", "sha256", "count", "elf_count", "alias_count"}, "gcc_elf_set_missing")
    marker = ({"kind": "elf_recipe_delta", "sha256": entry["build_recipe"]["sha256"]}
              if "build_recipe" in entry else {**sentinel, "kind": "elf_set"})
    conditions.extend([marker,
                       {"kind": "absent_basename_glob", "pattern": "erase_fn_imps.hpp"}])
    return conditions


def trixie_backport_holds(entry, finding, *, proofs, report):
    from deploy import (
        glibc_trixie_materials,
        krb5_trixie_materials,
        openssl_trixie_materials,
        util_linux_trixie_materials,
    )

    source = finding["source_package"]
    cve = finding["vulnerability_id"]
    require(source in TRIXIE_BACKPORT_PINS, "trixie_backport_fix")
    installed_receipt = report.get(TRIXIE_BACKPORT_FIELDS[source]) if report is not None else None
    pins = TRIXIE_BACKPORT_PINS[source]
    receipt_filename = "qualification.json"
    expected_commit = TRIXIE_BACKPORT_COMMITS.get(source, {}).get(cve)
    if source == "openssl":
        receipt_hash = entry["trixie_backport_receipt"].get("sha256")
        if receipt_hash == openssl_trixie_materials.RELEASE.SHA256:
            # The upstream release receipt pins its source lock, packages and ELF payloads.
            pins = {"receipt": receipt_hash}
            expected_commit = OPENSSL_RELEASE_NOTES if cve in OPENSSL_RELEASE_ADVISORIES else None
        elif receipt_hash == OPENSSL_DANE_PINS["receipt"]:
            pins = OPENSSL_DANE_PINS
            if cve == OPENSSL_DANE_ADVISORY:
                expected_commit = OPENSSL_DANE_PROPOSAL
        openssl = openssl_trixie_materials.select(pins["receipt"])
        receipt_filename = openssl.filename
    else:
        openssl = None
    require(expected_commit and expected_commit in entry["vendor_evidence"], "trixie_backport_fix")
    disposition = (
        "code_not_present" if (source, cve) in TRIXIE_ABSENT_CODE else "fixed_by_backport"
    )
    require(entry["disposition"] == disposition, "trixie_backport_disposition")
    module = {
        "krb5": krb5_trixie_materials,
        "openssl": openssl,
        "util-linux": util_linux_trixie_materials,
        "glibc": glibc_trixie_materials,
    }[source]
    scope = finding["scope"]
    version = {"os": "13.8", "compiled": "13"}.get(scope)
    require(version is not None and finding["severity"] == "High" and
            finding["distro"] == {"name": "debian", "version": version} and
            finding["namespace"] == "debian:distro:debian:13" and
            finding["data_source"] == "https://security-tracker.debian.org/tracker/" + cve and
            finding["fix_state"] in ("not-fixed", "wont-fix"), "trixie_backport_scope")

    packages = {item["name"]: item for item in finding["packages"]}
    package_versions = (module.PACKAGE_VERSIONS if source == "util-linux" else
                        dict.fromkeys(module.RUNTIME_PACKAGES, module.VERSION))
    require(set(packages) == set(module.RUNTIME_PACKAGES) and
            len(finding["packages"]) == len(packages), "trixie_backport_packages")
    for name, item in packages.items():
        binary_version = package_versions[name]
        purl = (
            f"pkg:deb/debian/{name}@{quote(binary_version, safe='')}"
            f"?arch=amd64&distro=debian-{version}"
        )
        # Grype's OS inventory omits upstream when the binary name is the source name.
        if name != source or scope == "compiled":
            upstream = source
            if scope == "os" and binary_version != module.VERSION:
                upstream += "@" + module.VERSION
            purl += "&upstream=" + quote(upstream, safe="")
        require(item == {"name": name, "version": binary_version, "type": "deb", "purl": purl},
                "trixie_backport_package_identity")

    directory = f"deploy/{source}-trixie-backport"
    required = pins.get("materials", ())
    if "recipe" in pins:
        required = (pins["recipe"], *required)
    receipt_hash = pins["receipt"]
    expected = {"path": f"{directory}/{receipt_filename}", "sha256": receipt_hash}
    condition = {"kind": "debian_trixie_backport", "sha256": receipt_hash}
    required_evidence = [{"path": f"{directory}/{name}", "sha256": sha} for name, sha in required]
    require(module.SHA256 == receipt_hash and
            all(item in proofs for item in required_evidence) and
            entry["trixie_backport_receipt"] == expected and expected in proofs and
            entry.get("conditions") == [condition] and
            "backport_inventory" not in entry and "build_recipe" not in entry,
            "trixie_backport_receipt")
    require(installed_receipt == receipt_hash, "trixie_backport_image")
    return True


def sqlite_rebuild_holds(entry, finding, *, facts, proofs):
    from qualification.debian_138_refresh.verify_refresh import controls

    cve = finding["vulnerability_id"]
    fix = SQLITE_FIXES.get(cve)
    package = {"name": "libsqlite3-0", "type": "deb", "version": SQLITE_VERSION,
               "purl": f"pkg:deb/debian/libsqlite3-0@{SQLITE_VERSION}"
                       "?arch=amd64&distro=debian-13.8&upstream=sqlite3"}
    require(fix and fix in entry["vendor_evidence"] and finding == {
        "vulnerability_id": cve, "source_package": "sqlite3", "scope": "os",
        "severity": "High", "distro": {"name": "debian", "version": "13.8"},
        "fix_state": "wont-fix", "namespace": "debian:distro:debian:13",
        "data_source": "https://security-tracker.debian.org/tracker/" + cve, "packages": [package],
    }, "sqlite_rebuild_scope")
    require(entry["disposition"] == "fixed_by_backport"
            and entry["conditions"] == [SQLITE_CONDITION]
            and not {"trixie_backport_receipt", "backport_inventory", "build_recipe"} & entry.keys()
            and all({"path": path, "sha256": digest} in proofs
                    for path, digest in SQLITE_PROOFS.items()),
            "sqlite_rebuild_recipe")
    raw_status = (getattr(facts, "captured", None) or {}).get(DPKG_STATUS, b"")
    require(0 < len(raw_status) <= 8 * 1024**2, "sqlite_rebuild_status")
    rows = [row for row in controls(raw_status)
            if row.get("Package") == "libsqlite3-0"
            or row.get("Source", row.get("Package", "")).partition(" ")[0] == "sqlite3"]
    require(len(rows) == 1 and rows[0].get("Package") == "libsqlite3-0"
            and rows[0].get("Status") == "install ok installed"
            and rows[0].get("Source") in ("sqlite3", f"sqlite3 ({SQLITE_VERSION})")
            and rows[0].get("Architecture") == "amd64"
            and rows[0].get("Version") == SQLITE_VERSION, "sqlite_rebuild_status")
    libraries = {path: row for path, row in (facts.entries or {}).items() if re.fullmatch(
        r"libsqlite3(?:-[^/]+)?\.so(?:\..+)?", PurePosixPath(path).name)}
    return libraries == {
        SQLITE_LIBRARY: {"path": SQLITE_LIBRARY, "type": "elf",
                         "class": 64, "machine": 62, "sha256": SQLITE_ELF_SHA256},
        SQLITE_ALIAS: {"path": SQLITE_ALIAS, "type": "symlink",
                       "target": PurePosixPath(SQLITE_LIBRARY).name},
    }


def ncurses_backport_holds(entry, finding, *, facts, proofs):
    from qualification.debian_138_refresh.verify_refresh import controls

    require(fingerprint(finding) == NCURSES_FINDING and NCURSES_FIX in entry["vendor_evidence"],
            "ncurses_backport_scope")
    require(entry["disposition"] == "fixed_by_backport"
            and entry["conditions"] == [NCURSES_CONDITION]
            and not {"trixie_backport_receipt", "backport_inventory", "build_recipe"} & entry.keys()
            and all({"path": path, "sha256": sha} in proofs
                    for path, sha in NCURSES_PROOFS.items()),
            "ncurses_backport_evidence")
    captured = facts.captured or {}
    status, receipt = captured.get(DPKG_STATUS, b""), captured.get(NCURSES_RECEIPT, b"")
    if (not 0 < len(status) <= 8 * 1024**2 or not 0 < len(receipt) <= NCURSES_RECEIPT_LIMIT
            or hashlib.sha256(receipt).hexdigest() != NCURSES_RECEIPT_SHA):
        return False
    rows = [row for row in controls(status)
            if row.get("Package") in NCURSES_PACKAGE_IDENTITIES
            or row.get("Source", row.get("Package", "")).partition(" ")[0] == "ncurses"]
    if len(rows) != len(NCURSES_PACKAGE_IDENTITIES):
        return False
    observed = {}
    for row in rows:
        name, version = row.get("Package"), row.get("Version")
        if (name in observed or row.get("Status") != "install ok installed"
                or row.get("Source") not in ("ncurses", f"ncurses ({version})")
                or (name == "ncurses-bin" and row.get("Essential") != "yes")):
            return False
        observed[name] = (version, row.get("Architecture"))
    if observed != NCURSES_PACKAGE_IDENTITIES:
        return False

    entries = facts.entries or {}
    for path, sha in NCURSES_ELFS.items():
        if entries.get(path) != {
            "path": path, "type": "elf", "class": 64, "machine": 62, "sha256": sha,
        }:
            return False
        if path != NCURSES_INFOCMP:
            alias = path.removesuffix(".5")
            if entries.get(alias) != {
                "path": alias, "type": "symlink", "target": PurePosixPath(path).name,
            }:
                return False
    infocmp_paths = {path for path in facts[0] if PurePosixPath(path).name == "infocmp"}
    return (
        getattr(facts, "ncurses_stock_seen", None) is False
        and (facts.attributes or {}).get(NCURSES_INFOCMP)
        == {"mode": 0o755, "uid": 0, "gid": 0, "has_capability": False}
        and infocmp_paths == {NCURSES_INFOCMP}
    )


def pruned_runtime_holds(entry, finding, *, facts, proofs, acl_report=None):
    from qualification.debian_138_refresh.verify_refresh import controls

    cve = finding["vulnerability_id"]
    rule = PRUNED_RUNTIME.get(cve)
    if entry["conditions"] == [ACL_DESCRIPTOR_CONDITION]:
        from deploy import acl_path_backport

        require(cve in ACL_DESCRIPTOR_DISPOSITIONS, "acl_descriptor_advisory")
        library = {"version": acl_path_backport.VERSION, "elf_sha256": acl_path_backport.ELF_SHA256}
        require(acl_report is not None and acl_report.get("library") == library,
                "acl_descriptor_image_binding")
        rule = {
            **PRUNED_RUNTIME["CVE-2026-54370"],
            "version": library["version"],
            "providers": (("/usr/lib/x86_64-linux-gnu/libacl.so.1.2.2400", ("libacl.so.1",),
                           library["elf_sha256"]),),
            "proofs": ACL_DESCRIPTOR_PROOFS,
            "disposition": ACL_DESCRIPTOR_DISPOSITIONS[cve],
        }
        condition = ACL_DESCRIPTOR_CONDITION
    else:
        condition = {"kind": "pruned_debian_runtime", "source": finding["source_package"]}
    require(rule is not None and rule["vendor"] in entry["vendor_evidence"],
            "pruned_runtime_scope")
    source, version = rule["source"], rule["version"]
    packages = [{"name": name, "type": "deb", "version": version,
                 "purl": f"pkg:deb/debian/{name}@{quote(version, safe='')}"
                         f"?arch=amd64&distro=debian-13.8&upstream={source}"}
                for name in rule["packages"]]
    require(finding == {
        "vulnerability_id": cve, "source_package": source, "scope": "os",
        "severity": "High", "distro": {"name": "debian", "version": "13.8"},
        "fix_state": "wont-fix", "namespace": "debian:distro:debian:13",
        "data_source": "https://security-tracker.debian.org/tracker/" + cve,
        "packages": packages,
    }, "pruned_runtime_scope")
    require(entry["disposition"] == rule["disposition"]
            and entry["conditions"] == [condition]
            and not {"trixie_backport_receipt", "backport_inventory", "build_recipe"} & entry.keys()
            and all({"path": path, "sha256": digest} in proofs
                    for path, digest in rule["proofs"].items()), "pruned_runtime_evidence")
    raw_status = (getattr(facts, "captured", None) or {}).get(DPKG_STATUS, b"")
    require(0 < len(raw_status) <= 8 * 1024**2, "pruned_runtime_dpkg")
    status_rows = list(controls(raw_status))
    installed = [row for row in status_rows
                 if row.get("Status", "").endswith(" installed")
                 and (row.get("Package") in rule["packages"]
                      or row.get("Source", row.get("Package", "")).partition(" ")[0] == source
                      or any(fnmatch.fnmatchcase(row.get("Package", ""), pattern)
                             for pattern in rule["additional_package_globs"]))]
    require(len(installed) == len(packages)
            and {row.get("Package") for row in installed} == set(rule["packages"])
            and all(row.get("Version") == version and row.get("Architecture") == "amd64"
                    and row.get("Source") in (source, f"{source} ({version})")
                    and row.get("Status") == "install ok installed" for row in installed),
            "pruned_runtime_dpkg")
    names, files = facts
    if cve == "CVE-2026-82560":
        debconf = [row for row in status_rows if row.get("Package") == "debconf"]
        if len(debconf) == 1 and all(debconf[0].get(field) == value for field, value in {
            "Version": "1.5.91", "Architecture": "all", "Status": "install ok installed",
        }.items()) and debconf[0].get("Source", "debconf") in ("debconf", "debconf (1.5.91)"):
            names = names - facts.verified_debconf_text
    if not conditions_hold([{"kind": "absent_basename_glob", "pattern": pattern}
                            for pattern in rule["forbidden"]], (names, files)):
        return False
    entries = facts.entries or {}
    for target, aliases, digest in rule["providers"]:
        path = PurePosixPath(target)
        loader_name = path.name.partition(".so")[0] + ".so"
        paths = {name for name in entries
                 if fnmatch.fnmatchcase(PurePosixPath(name).name, loader_name + "*")}
        allowed = {str(path.with_name(alias)) for alias in aliases}
        if paths != {target, *allowed} or entries[target] != {
            "path": target, "type": "elf", "class": 64, "machine": 62, "sha256": digest,
        }:
            return False
        if any(entries[alias]["type"] != "symlink"
               or entries[alias].get("target") not in (path.name, target) for alias in allowed):
            return False
    return True


def expat_rebuild_holds(entry, finding, *, proofs, report):
    from deploy.expat_image import LOCAL_BACKPORT_PROOF, REBUILD_VERSION

    cve = finding["vulnerability_id"]
    state = EXPAT_FIX_STATES.get(cve)
    backport_commit = EXPAT_BACKPORT_COMMITS.get(cve)
    vendor_evidence = backport_commit or EXPAT_RELEASE_NOTES
    purl = f"pkg:deb/debian/libexpat1@{quote(REBUILD_VERSION, safe='')}"
    purl += "?arch=amd64&distro=debian-13.8&upstream=expat"
    package = {"name": "libexpat1", "type": "deb", "version": REBUILD_VERSION, "purl": purl}
    require(state and vendor_evidence in entry["vendor_evidence"] and finding == {
        "vulnerability_id": cve, "source_package": "expat", "scope": "os",
        "severity": "High", "distro": {"name": "debian", "version": "13.8"},
        "fix_state": state, "namespace": "debian:distro:debian:13",
        "data_source": "https://security-tracker.debian.org/tracker/" + cve,
        "packages": [package],
    }, "expat_rebuild_scope")
    expected_proofs = EXPAT_PROOFS
    if backport_commit:
        patch_name = f"{cve}.patch"
        expected_proofs = EXPAT_PROOFS | {
            f"deploy/expat-remediation/{patch_name}": LOCAL_BACKPORT_PROOF["patches"][patch_name],
        }
    require(entry["disposition"] == "fixed_by_backport"
            and entry["conditions"] == [EXPAT_CONDITION]
            and not {"trixie_backport_receipt", "backport_inventory", "build_recipe"} & entry.keys()
            and all({"path": path, "sha256": digest} in proofs
                    for path, digest in expected_proofs.items()), "expat_rebuild_recipe")
    require(report is not None, "expat_rebuild_image")
    return True


def reviewed_exception(entry, finding, *, facts, repo, now, archive=None, artifact_cache=None,
                       trixie_report=None, expat_report=None, acl_report=None):
    require(entry.get("fingerprint") == fingerprint(entry.get("finding")), "policy_fingerprint")
    require(entry["finding"] == finding, "policy_finding_changed")
    if entry.get("disposition") == "untriaged":
        return False
    require(entry.get("disposition") in DISPOSITIONS - {"untriaged"},
            "unknown_disposition")
    analyst, reviewers = entry.get("analyst"), entry.get("reviewers")
    require(isinstance(analyst, str) and analyst.strip() and isinstance(reviewers, list)
            and len(set(reviewers)) >= 2 and analyst not in reviewers and
            all(isinstance(item, str) and item.strip() for item in reviewers), "independent_review")
    require(isinstance(entry.get("analysis"), str) and len(entry["analysis"].strip()) >= 80,
            "exposure_analysis_missing")
    reviewed, expires = instant(entry.get("reviewed_at")), instant(entry.get("expires"))
    require(reviewed <= now + timedelta(minutes=5) and
            now < expires <= reviewed + timedelta(days=30),
            "review_expired")
    vendor = entry.get("vendor_evidence")
    require(isinstance(vendor, list) and bool(vendor), "vendor_evidence_missing")
    for value in vendor:
        url = urlsplit(value)
        require(url.scheme == "https" and url.hostname and not url.username and not url.password
                and not url.fragment and url.port in (None, 443), "vendor_evidence_url")
    proofs = entry.get("local_evidence")
    require(isinstance(proofs, list) and 1 <= len(proofs) <= 8, "local_evidence_missing")
    for proof in proofs:
        name = proof.get("path")
        require(isinstance(name, str) and not PurePosixPath(name).is_absolute() and
                ".." not in PurePosixPath(name).parts and "\\" not in name and
                name.startswith(("docs/", "deploy/", ".github/qualification/")), "proof_path")
        candidate = repo / name
        require(not candidate.is_symlink(), "proof_symlink")
        path = candidate.resolve(strict=True)
        require(path.is_relative_to(repo) and hash_file(path, 2 * 1024 * 1024) ==
                proof.get("sha256"), "proof_changed")
    if any(item.get("kind") == "sqlite_rebuild" for item in entry.get("conditions", ())):
        return sqlite_rebuild_holds(entry, finding, facts=facts, proofs=proofs)
    if NCURSES_CONDITION in entry.get("conditions", ()):
        return ncurses_backport_holds(entry, finding, facts=facts, proofs=proofs)
    if any(item.get("kind") in {"pruned_debian_runtime", "acl_descriptor_rebuild"}
           for item in entry.get("conditions", ())):
        return pruned_runtime_holds(
            entry, finding, facts=facts, proofs=proofs, acl_report=acl_report,
        )
    if any(item.get("kind") == "expat_rebuild" for item in entry.get("conditions", ())):
        return expat_rebuild_holds(entry, finding, proofs=proofs, report=expat_report)
    if "trixie_backport_receipt" in entry:
        return trixie_backport_holds(entry, finding, proofs=proofs, report=trixie_report)
    if entry["disposition"] == "fixed_by_backport":
        require(finding.get("scope") == "os" and finding.get("source_package") == "krb5" and
                finding.get("vulnerability_id") == "CVE-2026-119079" and
                finding.get("distro", {}).get("name") == "debian" and
                finding.get("packages") and all(item.get("name") in krb5_inventory.LIBRARIES and
                item.get("version") == krb5_inventory.VERSION and item.get("type") == "deb"
                for item in finding["packages"]), "backport_finding_scope")
        if "build_recipe" not in entry:
            # Immutable-subject mode retains the original strict 26 byte identities.
            proof = entry.get("backport_inventory")
            require(isinstance(proof, dict) and proof in proofs, "backport_inventory_missing")
            manifest = krb5_inventory.validate_manifest(read_json(repo / proof["path"]))
            require(entry.get("conditions") == krb5_inventory.archive_conditions(manifest),
                    "backport_archive_binding")
            return conditions_hold(entry["conditions"], facts)
        require(entry.get("conditions") == [{"kind": "backport_recipe",
                "sha256": entry.get("build_recipe", {}).get("sha256")}],
                "backport_archive_binding")
        recipe_artifact(entry, proofs=proofs, repo=repo, archive=archive,
                        cache=artifact_cache if artifact_cache is not None else {})
        return True
    elif entry["disposition"] in ("not_affected_build", "code_not_present"):
        expected = gcc_conditions(entry, finding, proofs=proofs, repo=repo)
        require(sorted(entry.get("conditions", []), key=canonical) ==
                sorted(expected, key=canonical), "gcc_archive_binding")
        if entry["disposition"] == "code_not_present" and "build_recipe" in entry:
            recipe, current, _ = recipe_artifact(entry, proofs=proofs, repo=repo, archive=archive,
                cache=artifact_cache if artifact_cache is not None else {})
            evidence = read_json(repo / entry["gcc_evidence"]["path"], 2 * 1024**2)
            reference = {item["path"]: item for item in recipe["elf_reference"]}
            require(elf_set_summary(reference) == evidence["elf_set"], "gcc_recipe_reference")
            elf_delta(recipe, current)
            return conditions_hold([item for item in expected
                                    if item["kind"] != "elf_recipe_delta"], current)
    return conditions_hold(entry.get("conditions"), facts)


def check_positive(report):
    found = {(item["artifact"].get("name"), item["artifact"].get("version"),
              item["vulnerability"]["id"]) for item in report["matches"]}
    require(EXPECTED_CONTROL <= found, "positive_control_not_detected")


def check_fixture(fixture):
    expected = {("freerdp", "3.15.0", "pkg:generic/freerdp@3.15.0",
                 "cpe:2.3:a:freerdp:freerdp:3.15.0:*:*:*:*:*:*:*"),
                ("guacamole-server", "1.5.5", "pkg:generic/guacamole-server@1.5.5",
                 "cpe:2.3:a:apache:guacamole:1.5.5:*:*:*:*:*:*:*")}
    components = fixture.get("components")
    require(fixture.get("bomFormat") == "CycloneDX" and fixture.get("specVersion") == "1.4"
            and isinstance(components, list) and len(components) == 2,
            "positive_fixture_schema")
    require({tuple(item.get(key) for key in ("name", "version", "purl", "cpe"))
             for item in components} == expected, "positive_fixture_components")
    require(fixture.get("metadata", {}).get("properties") == [
        {"name": "pamolive:synthetic-positive-control", "value": "true; not an installed image"}],
        "positive_fixture_identity")


def verify_trixie_sbom(sca_sbom, report, config_id, properties):
    from deploy import native_sbom

    expected, dependencies, _ = native_sbom.debian_components(report, config_id, "image_config")
    refs = {item["bom-ref"] for item in expected}
    purls = {item["purl"] for item in expected if "purl" in item}
    pending = list(sca_sbom["components"])
    observed = []
    while pending:
        item = pending.pop()
        pending.extend(item.get("components", []))
        if item.get("bom-ref") in refs or item.get("purl") in purls:
            observed.append(item)
    require(sorted(observed, key=canonical) == sorted(expected, key=canonical) and
            sorted((row for row in sca_sbom["dependencies"] if row["ref"] in refs), key=canonical)
            == sorted(dependencies, key=canonical), "trixie_backport_sbom_components")
    require(properties.get("pamolive:sbom:debian-archive-sha256") == report["archive_sha256"]
            and properties.get("pamolive:sbom:openssl-receipt-sha256")
            == report["openssl_receipt_sha256"],
            "trixie_backport_sbom_binding")
    if "util_linux_receipt_sha256" in report:
        require(properties.get("pamolive:sbom:util-linux-receipt-sha256") ==
                report["util_linux_receipt_sha256"], "trixie_util_linux_sbom_binding")
    if "glibc_receipt_sha256" in report:
        require(properties.get("pamolive:sbom:glibc-receipt-sha256") ==
                report["glibc_receipt_sha256"], "trixie_glibc_sbom_binding")


def verify_expat_sbom(sca_sbom, report, config_id, properties):
    from deploy import expat_image, native_sbom

    expected, dependencies, roots = native_sbom.expat_components(report, config_id, "image_config")
    prefixes = (native_sbom.PREFIX + "expat:", native_sbom.PREFIX + "expat-file:")
    names = {item["name"] for item in expected} | {"libexpat1", "libexpat1-dev"}
    purl_prefixes = ("pkg:generic/expat@", "pkg:deb/debian/libexpat1@")
    path_keys = {"pamolive:native:path", "pamolive:native:alias"}
    paths = {prop["value"] for item in expected for prop in item.get("properties", [])
             if prop["name"] in path_keys}
    image_ref = native_sbom.PREFIX + "image:image_config:" + config_id
    image_count = 0
    observed = []
    pending = list(sca_sbom["components"])
    metadata_component = sca_sbom["metadata"].get("component")
    if metadata_component is not None:
        pending.append(metadata_component)
    count = 0
    while pending:
        item = pending.pop()
        count += 1
        require(count <= 5000, "expat_sbom_component_budget")
        pending.extend(item.get("components", []))
        ref = item.get("bom-ref", "")
        if ref == image_ref:
            require(item.get("type") == "container", "expat_sbom_image_component")
            image_count += 1
        if (ref.startswith(prefixes) or item.get("name") in names
                or item.get("purl", "").startswith(purl_prefixes)
                or any(prop.get("name") in path_keys and prop.get("value") in paths
                       for prop in item.get("properties", []))):
            observed.append(item)

    observed_edges = [row for row in sca_sbom["dependencies"] if row["ref"].startswith(prefixes)]
    image_edges = [row for row in sca_sbom["dependencies"] if row["ref"] == image_ref]
    require(sorted(observed, key=canonical) == sorted(expected, key=canonical)
            and sorted(observed_edges, key=canonical) == sorted(dependencies, key=canonical)
            and image_count == len(image_edges) == 1
            and isinstance(image_edges[0].get("dependsOn"), list)
            and all(image_edges[0]["dependsOn"].count(ref) == 1 for ref in roots),
            "expat_sbom_components")
    expected_hash = hashlib.sha256(expat_image.report_bytes(report)).hexdigest()
    require(properties.get("pamolive:sbom:expat-input-sha256") == expected_hash,
            "expat_sbom_binding")


def verify_acl_sbom(sca_sbom, report, config_id, properties):
    from deploy import native_sbom

    components, dependencies, roots = native_sbom.acl_components(
        report, config_id, "image_config"
    )
    refs = {item["bom-ref"] for item in components}
    prefixes = tuple(native_sbom.PREFIX + suffix for suffix in ("acl-deb:", "acl-elf:"))
    names = set(report["packages"])
    purls = tuple(f"pkg:deb/debian/{name}@" for name in names)
    paths = {path for package in report["packages"].values() for path in package["binaries"]}
    image_ref = native_sbom.PREFIX + "image:image_config:" + config_id
    pending = list(sca_sbom["components"])
    if sca_sbom["metadata"].get("component") is not None:
        pending.append(sca_sbom["metadata"]["component"])
    observed = []
    image_components = 0
    count = 0
    while pending:
        item = pending.pop()
        count += 1
        require(count <= 5000, "acl_sbom_component_budget")
        pending.extend(item.get("components", []))
        ref = item.get("bom-ref", "")
        if ref == image_ref:
            require(item.get("type") == "container", "acl_sbom_image_component")
            image_components += 1
        if (ref.startswith(prefixes)
                or item.get("name") in names
                or item.get("purl", "").startswith(purls)
                or any(prop.get("name") == "pamolive:native:path" and prop.get("value") in paths
                       for prop in item.get("properties", []))):
            observed.append(item)
    edges = sca_sbom["dependencies"]
    package_edges = [row for row in edges if row["ref"] in refs or row["ref"].startswith(prefixes)]
    image_edges = [row for row in edges if row["ref"] == image_ref]
    require(sorted(observed, key=canonical) == sorted(components, key=canonical)
            and sorted(package_edges, key=canonical) == sorted(dependencies, key=canonical)
            and image_components == len(image_edges) == 1
            and isinstance(image_edges[0].get("dependsOn"), list)
            and all(image_edges[0]["dependsOn"].count(ref) == 1 for ref in roots),
            "acl_sbom_components")
    expected_hash = hashlib.sha256((canonical(report) + "\n").encode("ascii")).hexdigest()
    require(properties.get("pamolive:sbom:acl-input-sha256") == expected_hash
            and properties.get("pamolive:sbom:acl-archive-sha256") == report["archive_sha256"]
            and properties.get("pamolive:sbom:acl-qualification-sha256")
            == report["qualification_sha256"], "acl_sbom_binding")


def qualify(os_report, compiled_report, positive_report, compiled_sbom, policy, *,
            config_id, config_bytes, facts, repo, now=None, archive=None, revision=None,
            archive_sha256=None, require_gcc_runtime=False, require_gcc_native_sdk=False):
    """Pure policy evaluation after files/archive identities have been checked."""
    now = now or datetime.now(UTC)
    require(policy.get("schema") == SCHEMA and policy.get("version") == 1, "policy_version")
    databases = [validate_report(report, expected_from=source, now=now) for report, source in (
        (os_report, "docker-archive"), (compiled_report, "sbom"), (positive_report, "sbom"))]
    require(databases[0] == databases[1] == databases[2], "database_mismatch")
    check_positive(positive_report)
    target = os_report.get("source", {}).get("target")
    require(os_report.get("source", {}).get("type") == "image" and isinstance(target, dict)
            and target.get("imageID") == config_id and target.get("os") == "linux"
            and target.get("architecture") == "amd64", "os_image_identity")
    require(base64.b64decode(target.get("config", ""), validate=True) == config_bytes,
            "os_configuration_bytes")
    for report in (compiled_report, positive_report):
        require(report.get("source", {}).get("type") == "sbom-file", "sbom_source")
    properties = compiled_sbom.get("metadata", {}).get("properties", [])
    require(len({item["name"] for item in properties}) == len(properties), "duplicate_property")
    props = {item["name"]: item["value"] for item in properties}
    require(props.get("pamolive:sbom:image-digest-kind") == "image_config" and
            props.get("pamolive:sbom:image-digest") == config_id, "sbom_image_identity")
    expected_cpes = {"cpe:2.3:a:freerdp:freerdp:3.33.1:*:*:*:*:*:*:*",
                     "cpe:2.3:a:apache:guacamole:1.6.0:*:*:*:*:*:*:*"}
    require(expected_cpes <= {item.get("cpe") for item in compiled_sbom.get("components", [])},
            "compiled_inventory_missing")
    from deploy import acl_consumer_runtime as acl_runtime
    from deploy import gcc_consumer_runtime, gcc_native_wheels

    acl_present = acl_runtime.INSTALLED_QUALIFICATION in facts[0]
    acl_sbom = any(name.startswith("pamolive:sbom:acl-") for name in props)
    acl_report = None
    if acl_present or acl_sbom:
        require(acl_present and acl_sbom and getattr(facts, "elf_linkage", None) is not None
                and isinstance(revision, str) and qualified_image.REVISION.fullmatch(revision)
                and isinstance(archive_sha256, str) and SHA.fullmatch(archive_sha256),
                "acl_product_image_binding")
        acl_report = acl_runtime.inspect_facts(facts, {
            "image_id": config_id, "archive_sha256": archive_sha256, "revision": revision,
        }, repo=repo)
        verify_acl_sbom(compiled_sbom, acl_report, config_id, props)
    gcc_runtime = None
    gcc_present = gcc_consumer_runtime.INSTALLED_PROFILE in facts[0]
    native_sdk_present = not facts[0].isdisjoint(gcc_consumer_runtime.NATIVE_RECEIPTS.values())
    if require_gcc_runtime or gcc_present or require_gcc_native_sdk or native_sdk_present:
        require(gcc_present and isinstance(facts, ArchiveFacts)
                and isinstance(revision, str) and qualified_image.REVISION.fullmatch(revision)
                and isinstance(archive_sha256, str) and SHA.fullmatch(archive_sha256),
                "gcc_runtime_archive_binding")
        gcc_runtime = {
            **gcc_consumer_runtime.inspect_facts(facts, repo, require=require),
            "image_config_id": config_id, "archive_sha256": archive_sha256, "revision": revision,
        }
        if require_gcc_native_sdk or native_sdk_present:
            gcc_runtime["native_sdk"] = gcc_consumer_runtime.inspect_native_sdk(
                facts, repo, require=require, read_json=json_bytes,
            )
    python_wheels = gcc_native_wheels.inspect_facts(facts, repo)
    if python_wheels is not None:
        require(gcc_runtime is not None, "gcc_native_wheels_archive_binding")
        gcc_runtime["python_wheels"] = python_wheels
    entries = policy.get("findings")
    require(isinstance(entries, list) and len(entries) <= 1000, "policy_findings")
    indexed = {}
    for entry in entries:
        key = entry.get("fingerprint")
        require(key == fingerprint(entry.get("finding")) and key not in indexed,
                "policy_fingerprint")
        require(entry.get("disposition") in DISPOSITIONS,
                "unknown_disposition")
        indexed[key] = entry
    blockers, groups = [], {}
    summaries = {}
    for scope, report in (("os", os_report), ("compiled", compiled_report)):
        summaries[scope] = {"severities": dict(Counter(
            item["vulnerability"]["severity"] for item in report["matches"])),
            "matches": len(report["matches"]),
            "ignored_matches": len(report.get("ignoredMatches", []))}
        if report.get("ignoredMatches", []):
            blockers.append({"code": "unreviewed_suppressed_matches", "scope": scope,
                             "count": len(report["ignoredMatches"])})
        for item in report["matches"]:
            vulnerability = item["vulnerability"]
            if vulnerability["severity"] == "Critical":
                blockers.append({"code": "critical", "scope": scope,
                                 "id": vulnerability["id"]})
            elif vulnerability["severity"] == "High" and (
                    vulnerability["fix"]["state"] == "fixed" or
                    vulnerability["fix"]["versions"]):
                blockers.append({"code": "high_fix_available", "scope": scope,
                                 "id": vulnerability["id"]})
        groups.update(high_groups(report, scope))
    trixie_report = None
    trixie_findings = [
        finding for key, finding in groups.items()
        if "trixie_backport_receipt" in indexed.get(key, {})
        and indexed[key]["disposition"] != "untriaged"
    ]
    if trixie_findings:
        from deploy import debian_refresh_inventory

        require(archive is not None and Path(archive).name == qualified_image.ARCHIVE and
                isinstance(revision, str) and qualified_image.REVISION.fullmatch(revision),
                "trixie_backport_bundle")
        modes = {"kerberos_backport": True, "openssl_backport": True}
        if any(finding["source_package"] == "util-linux" for finding in trixie_findings):
            modes["util_linux_backport"] = True
        if ("pamolive:sbom:glibc-receipt-sha256" in props
                or any(finding["source_package"] == "glibc" for finding in trixie_findings)):
            modes.update(util_linux_backport=True, glibc_backport=True)
        trixie_report = debian_refresh_inventory.inspect_bundle(Path(archive).parent, revision,
                                                                **modes)
        require(trixie_report["image_config_id"] == config_id, "trixie_backport_config")
        verify_trixie_sbom(compiled_sbom, trixie_report, config_id, props)
    expat_report = None
    if any(indexed.get(key, {}).get("conditions") == [EXPAT_CONDITION]
           and indexed[key]["disposition"] != "untriaged" for key in groups):
        from deploy import expat_image

        require(archive is not None and Path(archive).name == qualified_image.ARCHIVE
                and isinstance(archive_sha256, str) and SHA.fullmatch(archive_sha256),
                "expat_rebuild_bundle")
        expat_report = expat_image.examine(archive, config_id, reviewed_rebuild=True)
        require(expat_report["archive_sha256"] == archive_sha256, "expat_rebuild_archive")
        verify_expat_sbom(compiled_sbom, expat_report, config_id, props)
    artifact_cache = {}
    for key, finding in groups.items():
        entry = indexed.get(key)
        if entry is None or not reviewed_exception(entry, finding, facts=facts, repo=repo, now=now,
                                                   archive=archive, artifact_cache=artifact_cache,
                                                   trixie_report=trixie_report,
                                                   expat_report=expat_report,
                                                   acl_report=acl_report):
            blockers.append({"code": "untriaged_high", "fingerprint": key, "finding": finding})
    require(all(item[2]["image_config_id"] == config_id for item in artifact_cache.values()),
            "recipe_image_config_changed")
    return {"schema": "pamolive.image-scan-result.v1", "passed": not blockers,
            "all_findings_clear": all(not report["matches"] and not report.get("ignoredMatches", [])
                                      for report in (
                os_report, compiled_report)), "config_id": config_id,
            "scanner_version": TOOL_VERSION, "database": databases[0], "summary": summaries,
            "high_finding_groups": len(groups), "blockers": blockers,
            "coverage": "OS archive plus declared compiled/application SBOM; not exhaustive SCA",
            "decisions": [{"fingerprint": key, "disposition": indexed[key]["disposition"]}
                          for key in groups if key in indexed],
            "elf_set": getattr(facts, "elf_set", None),
            "layer_diff_ids": getattr(facts, "layer_digests", None),
            "artifact_qualifications": [item[2] for item in artifact_cache.values()],
            **({"gcc_consumer_runtime": gcc_runtime} if gcc_runtime is not None else {}),
            "cryptographic_build_attestation_verified": False, "build_verified": False}


def referenced(policy_path, item):
    name = item.get("file")
    require(isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_.-]+", name), "reference_path")
    path = policy_path.parent / name
    require(hash_file(path, 1024 * 1024) == item.get("sha256"), "reference_hash")
    return path


def elf_inventory_bytes(metadata, facts, policy_report):
    inventory = {
        "schema": "pamolive.image-elf-inventory.v1",
        "revision": metadata["revision"],
        "platform": metadata["platform"],
        "config_id": metadata["image_id"],
        "archive_sha256": metadata["archive_sha256"],
        "layer_diff_ids": facts.layer_digests,
        "policy_result_sha256": hashlib.sha256(policy_report).hexdigest(),
        "elf_set": facts.elf_set,
        "entries": [facts.entries[path] for path in sorted(facts.entries)],
        "build_verified": False,
        "cryptographic_build_attestation_verified": False,
        "cxx_template_instantiation_verified": False,
    }
    if facts.elf_linkage is not None:
        extended = dict(inventory, schema="pamolive.image-elf-inventory.v2",
                        elf_linkage=facts.elf_linkage)
        raw = (canonical(extended) + "\n").encode()
        if len(raw) <= ELF_INVENTORY_BUDGET:
            return raw
        extended.update(elf_linkage={}, elf_linkage_status="output_budget_exceeded")
        raw = (canonical(extended) + "\n").encode()
        if len(raw) <= ELF_INVENTORY_BUDGET:
            return raw
    raw = (canonical(inventory) + "\n").encode()
    require(len(raw) <= ELF_INVENTORY_BUDGET, "elf_inventory_budget")
    return raw


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("bundle", "revision", "os-report", "compiled-sbom", "compiled-report",
                 "positive-report", "scanner-archive", "policy", "output"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--elf-inventory-output", type=Path)
    parser.add_argument("--observe-elf-linkage", action="store_true")
    parser.add_argument("--require-gcc-runtime", action="store_true")
    parser.add_argument("--require-gcc-native-sdk", action="store_true")
    args = parser.parse_args(argv)
    fd, inventory_fd = None, None
    try:
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        require(not args.observe_elf_linkage or args.elf_inventory_output is not None,
                "elf_linkage_output_required")
        policy_path = Path(args.policy).resolve(strict=True)
        require(policy_path.parent.name == "qualification" and
                policy_path.parent.parent.name == ".github", "policy_location")
        repo = policy_path.parent.parent.parent.resolve(strict=True)
        policy = read_json(policy_path, 1024 * 1024)
        tool_path = referenced(policy_path, policy["scanner_pin"])
        tool = read_json(tool_path, 65536)
        require(tool.get("schema") == "pamolive.grype-release-pin.v1" and
                tool.get("version") == TOOL_VERSION and tool.get("archive_sha256") == TOOL_SHA256,
                "scanner_pin")
        require(hash_file(args.scanner_archive, 128 * 1024 * 1024) == TOOL_SHA256,
                "scanner_archive_hash")
        control_path = referenced(policy_path, policy["positive_control"])
        check_fixture(read_json(control_path))
        bundle = Path(args.bundle).resolve(strict=True)
        # Read duplicate keys ourselves before reusing the existing read-only verifier.
        metadata = read_json(bundle / qualified_image.METADATA, 8192)
        archive = bundle / qualified_image.ARCHIVE
        require(metadata == qualified_image.verify_bundle(bundle, args.revision), "bundle_identity")
        conditions = [condition for entry in policy["findings"]
                      if entry.get("disposition") in DISPOSITIONS - {"untriaged"}
                      for condition in entry.get("conditions", [])]
        from deploy import acl_consumer_runtime as acl_runtime
        from deploy import (
            embedded_openssl,
            gcc_consumer_runtime,
            gcc_native_wheels,
            python_materials,
            shared_openssl,
        )

        native_sdk_paths = set(gcc_consumer_runtime.NATIVE_RECEIPTS.values())
        config, facts = bound_archive_facts(
            archive, metadata, conditions, capture_elf_set=args.elf_inventory_output is not None,
            observe_elf_linkage=args.observe_elf_linkage,
            read_paths=set(acl_runtime.READ_PATHS) | set(embedded_openssl.READ_PATHS)
            | set(shared_openssl.READ_PATHS) | native_sdk_paths
            | set(gcc_native_wheels.READ_PATHS)
            | {gcc_consumer_runtime.INSTALLED_PROFILE, gcc_consumer_runtime.STATUS},
            attribute_paths=set(acl_runtime.ATTRIBUTES) | {embedded_openssl.EXTENSION}
            | set(shared_openssl.READ_PATHS) | native_sdk_paths
            | {gcc_native_wheels.INSTALLED_PROFILE, gcc_native_wheels.EFFECTIVE_LOCK}
            | {gcc_consumer_runtime.INSTALLED_PROFILE},
        )
        os_report, compiled, positive, sbom = (read_json(path) for path in (
            args.os_report, args.compiled_report, args.positive_report, args.compiled_sbom))
        compiled_target = compiled["source"]["target"]
        positive_target = positive["source"]["target"]
        require(compiled_target == "/combined.cdx.json" or Path(compiled_target).resolve() ==
                Path(args.compiled_sbom).resolve(), "compiled_sbom_source")
        require(positive_target == "/control.cdx.json" or Path(positive_target).resolve() ==
                control_path.resolve(), "positive_control_source")
        manifest, manifest_sha = python_materials.load_manifest(
            repo / "deploy/python-materials.linux-amd64.json",
        )
        shared = shared_openssl.inspect_facts(facts, repo, require=require)
        if shared is None:
            observation = embedded_openssl.inspect_facts(
                facts, manifest, manifest_sha, require=require,
            )
            embedded_openssl.verify_sbom(
                sbom, observation, metadata["archive_sha256"], require=require,
            )
        else:
            require(python_materials.sha(facts.captured[embedded_openssl.MANIFEST]) == manifest_sha,
                    "shared_openssl_input_manifest")
            shared_openssl.verify_sbom(sbom, shared, metadata["archive_sha256"], require=require)
        result = qualify(os_report, compiled, positive, sbom, policy,
                         config_id=metadata["image_id"], config_bytes=config, facts=facts,
                         repo=repo, archive=archive, revision=args.revision,
                         archive_sha256=metadata["archive_sha256"],
                         require_gcc_runtime=args.require_gcc_runtime,
                         require_gcc_native_sdk=args.require_gcc_native_sdk)
        require(hash_file(archive) == metadata["archive_sha256"], "archive_changed_during_scan")
        result["input_sha256"] = {name: hash_file(path) for name, path in (
            ("qualified_image", bundle / qualified_image.METADATA), ("archive", archive),
            ("os_report", args.os_report), ("compiled_report", args.compiled_report),
            ("positive_report", args.positive_report), ("compiled_sbom", args.compiled_sbom),
            ("positive_fixture", control_path), ("policy", policy_path),
            ("scanner_pin", tool_path))}
        result["source_targets"] = {"compiled": compiled_target, "positive": positive_target,
                                    "binding": "fixed read-only CI mounts or identical host paths"}
        policy_report = (canonical(result) + "\n").encode()
        if args.elf_inventory_output is not None:
            inventory = elf_inventory_bytes(metadata, facts, policy_report)
            inventory_fd = os.open(args.elf_inventory_output,
                                   os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            fd = None
            stream.write(policy_report)
        if inventory_fd is not None:
            with os.fdopen(inventory_fd, "wb") as stream:
                inventory_fd = None
                stream.write(inventory)
    except (ValueError, OSError, KeyError, TypeError, AttributeError, RecursionError,
            tarfile.TarError, EOFError) as exc:
        if fd is not None:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(canonical({"passed": False, "error": str(exc) if isinstance(
                    exc, ScanPolicyError) else "qualification_failed"}) + "\n")
        print(json.dumps({"passed": False, "error": str(exc) if isinstance(
            exc, ScanPolicyError) else "qualification_failed"}))
        return 1
    finally:
        if inventory_fd is not None:
            os.close(inventory_fd)
    print(json.dumps({"passed": result["passed"], "high_groups": result["high_finding_groups"],
                      "blockers": len(result["blockers"]), "all_findings_clear":
                      result["all_findings_clear"]}))
    return 0 if result["passed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
