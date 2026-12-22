"""Verify the pinned MIT source signature in a fresh local GPG home.

This establishes a signature from MIT's published fingerprint, not a Web of
Trust certification or a complete revocation check. It never uses a keyserver.
"""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from qualification.krb5_1225 import source_review

ROOT = source_review.ROOT
KEY = ROOT / "deploy/krb5-remediation/materials/MIT-C449-keyserver-untrusted.asc"
KEY_SHA256 = "ec0471ac4181d5f063028831411a31cf31bfe94bdcd6c78baf57dadcb24f2167"
PRIMARY = "C4493CB739F4A89F9852CBC20CBA08575F8372DF"


def command(gpg, home, *args):
    environment = {key: value for key, value in os.environ.items() if not key.startswith("GPG")}
    environment["LC_ALL"] = "C"
    result = subprocess.run(
        [
            gpg,
            "--no-options",
            "--homedir",
            home,
            "--batch",
            "--no-autostart",
            "--no-auto-key-retrieve",
            *args,
        ],
        cwd=ROOT,
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=20,
        check=False,
    )
    if result.returncode or len(result.stdout) > 16384 or len(result.stderr) > 16384:
        raise ValueError("gpg_command_failed")
    return result.stdout.decode("utf-8", "strict")


def verify(gpg="gpg"):
    source_review.pinned(source_review.NEW)
    source_review.pinned(source_review.SIGNATURE)
    key = source_review.read(KEY, 6717)
    if len(key) != 6717 or source_review.sha(key) != KEY_SHA256:
        raise ValueError("key_pin")
    with tempfile.TemporaryDirectory(prefix="krb5-gpg-", dir=ROOT) as directory:
        home = "./" + Path(directory).relative_to(ROOT).as_posix()
        command(gpg, home, "--import", KEY.relative_to(ROOT).as_posix())
        listing = command(gpg, home, "--with-colons", "--fingerprint", "--list-keys")
        lines = [line.split(":") for line in listing.splitlines()]
        public = [line for line in lines if line[0] == "pub"]
        fingerprints = [line[9] for line in lines if line[0] == "fpr"]
        if (
            len(public) != 1
            or len(fingerprints) < 1
            or public[0][1] in {"e", "r"}
            or fingerprints[0] != PRIMARY
        ):
            raise ValueError("primary_fingerprint")
        status = command(
            gpg,
            home,
            "--status-fd",
            "1",
            "--verify",
            source_review.SIGNATURE.relative_to(ROOT).as_posix(),
            source_review.NEW.relative_to(ROOT).as_posix(),
        )
    events = [line.split() for line in status.splitlines() if line.startswith("[GNUPG:] ")]
    valid = [row for row in events if row[1] == "VALIDSIG"]
    good = [row for row in events if row[1] == "GOODSIG"]
    rejected = {"BADSIG", "ERRSIG", "EXPKEYSIG", "REVKEYSIG", "KEYEXPIRED", "SIGEXPIRED"}
    if (
        len(valid) != 1
        or valid[0][2] != PRIMARY
        or len(good) != 1
        or good[0][2] != PRIMARY[-16:]
        or any(row[1] in rejected for row in events)
    ):
        raise ValueError("signature_status")
    return {
        "schema": "pamolive.krb5-1.22.5-signature-review.v1",
        "source_sha256": source_review.PINS[source_review.NEW][1],
        "signature_sha256": source_review.PINS[source_review.SIGNATURE][1],
        "key_fingerprint": PRIMARY,
        "gpg_validsig": True,
        "revocation_completeness_proven": False,
        "product_admitted": False,
    }


if __name__ == "__main__":
    if len(sys.argv) > 2:
        raise SystemExit("usage: python -m qualification.krb5_1225.verify_signature [gpg]")
    print(json.dumps(verify(sys.argv[1] if len(sys.argv) == 2 else "gpg"), sort_keys=True))
