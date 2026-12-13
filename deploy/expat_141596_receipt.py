"""Validate bounded CDATA observations against one exact product image.

This diagnostic does not authorize an Expat VEX, image promotion, or release.
The caller must independently verify the GitHub run and Docker transport.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from pathlib import Path

SCHEMA = "pamolive.expat-141596-exact-image-observation/1"
SHA = re.compile(r"^[a-f0-9]{64}$")
IMAGE = re.compile(r"^sha256:[a-f0-9]{64}$")
REVISION = re.compile(r"^[a-f0-9]{40}$")
EXPECTED = {
    "wellformed": {"status": "ok", "error": "none", "text": "abZcdefZg"},
    "malformed": {
        "status": "error",
        "error": "unclosed_cdata_section",
        "text": "abZ",
    },
}
ELF = {
    "narrow": ("libexpat.so.1", "/usr/lib/x86_64-linux-gnu/libexpat.so.1.13.1"),
    "wide": ("libexpatw.so.1", "/usr/lib/x86_64-linux-gnu/libexpatw.so.1.13.1"),
}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def read_json(path: Path, limit: int) -> dict:
    require(path.is_file() and not path.is_symlink(), "missing or linked input")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    require(0 < len(raw) <= limit, "input size")
    payload = json.loads(raw)
    require(type(payload) is dict, "input object")
    return payload


def file_hash(path: Path, limit: int) -> str:
    require(path.is_file() and not path.is_symlink(), "missing or linked ELF")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    require(raw.startswith(b"\x7fELF") and len(raw) <= limit, "bounded ELF")
    return hashlib.sha256(raw).hexdigest()


def validate(
    qualified: dict,
    expat: dict,
    observations: dict[str, dict],
    libraries: dict,
    harnesses: dict[str, str],
    *,
    revision: str,
    run_id: int,
    attempt: int,
) -> dict:
    require(REVISION.fullmatch(revision) is not None, "revision")
    require(run_id > 0 and attempt > 0, "run identity")
    image_id = qualified.get("image_id")
    archive = qualified.get("archive_sha256")
    require(qualified.get("revision") == revision, "qualified revision")
    require(type(image_id) is str and IMAGE.fullmatch(image_id) is not None, "image ID")
    require(type(archive) is str and SHA.fullmatch(archive) is not None, "archive SHA")
    require(expat.get("image_id") == image_id, "Expat image ID")
    require(expat.get("archive_sha256") == archive, "Expat archive SHA")
    require(expat.get("product_qualified") is False, "premature product authority")
    binding = expat.get("payload_binding")
    require(type(binding) is dict, "payload binding")
    expected_hashes = binding.get("libraries")
    require(type(expected_hashes) is dict, "library hashes")
    require(set(observations) == set(ELF), "observation modes")
    require(type(libraries) is dict and set(libraries) == set(ELF), "library modes")
    require(set(harnesses) == set(ELF), "harness modes")
    observed = {}
    for mode, (soname, exact_path) in ELF.items():
        case = observations[mode]
        require(type(case) is dict and set(case) == {"library", *EXPECTED}, "case fields")
        require(all(case.get(name) == value for name, value in EXPECTED.items()), "case result")
        claimed = case["library"]
        require(
            type(claimed) is str
            and claimed.startswith("/")
            and len(claimed) <= 256
            and all(32 < ord(char) < 127 for char in claimed),
            "library claim",
        )
        bound = libraries[mode]
        require(
            type(bound) is dict and set(bound) == {"claim", "realpath", "sha256"},
            "library fields",
        )
        require(bound["claim"] == claimed and bound["realpath"] == exact_path, "loaded ELF path")
        digest = bound["sha256"]
        require(type(digest) is str and SHA.fullmatch(digest) is not None, "loaded ELF hash")
        require(expected_hashes.get(soname) == digest, "OCI ELF mismatch")
        require(
            type(harnesses[mode]) is str and SHA.fullmatch(harnesses[mode]) is not None,
            "harness hash",
        )
        observed[mode] = {
            "harness_sha256": harnesses[mode],
            "library_claim": claimed,
            "library_realpath": exact_path,
            "library_sha256": digest,
            "wellformed": EXPECTED["wellformed"],
            "malformed": EXPECTED["malformed"],
        }
    return {
        "schema": SCHEMA,
        "revision": revision,
        "run_id": run_id,
        "run_attempt": attempt,
        "image_id": image_id,
        "archive_sha256": archive,
        "observations": observed,
        "semantic_case_observed": True,
        "source_to_binary_proved": False,
        "product_qualified": False,
        "authorizes_exception": False,
        "publication_authorized": False,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qualified-image", type=Path, required=True)
    parser.add_argument("--expat-image", type=Path, required=True)
    parser.add_argument("--observations", type=Path, required=True)
    parser.add_argument("--libraries", type=Path, required=True)
    parser.add_argument("--harnesses", type=Path, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--run-id", type=int, required=True)
    parser.add_argument("--attempt", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require(not args.output.exists() and not args.output.is_symlink(), "output exists")
    observations = {
        mode: read_json(args.observations / f"{mode}.json", 4096) for mode in ELF
    }
    harnesses = {
        mode: file_hash(args.harnesses / f"{mode}.elf", 1024 * 1024) for mode in ELF
    }
    report = validate(
        read_json(args.qualified_image, 8192),
        read_json(args.expat_image, 2 * 1024 * 1024),
        observations,
        read_json(args.libraries, 8192),
        harnesses,
        revision=args.revision,
        run_id=args.run_id,
        attempt=args.attempt,
    )
    encoded = (json.dumps(report, sort_keys=True, separators=(",", ":")) + "\n").encode()
    fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(encoded)


if __name__ == "__main__":
    main()
