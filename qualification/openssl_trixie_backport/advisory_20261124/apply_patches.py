"""Install the reviewed production deltas into the Debian quilt series."""

from hashlib import sha256
import json
from pathlib import Path
import re
import sys


INPUTS = Path(__file__).resolve().parent
PATH = rb"(?:crypto|include|providers|ssl)/(?:[A-Za-z0-9_]+/)*[A-Za-z0-9_]+\.[ch]"
HEADER = re.compile(rb"(?m)^diff --git a/(" + PATH + rb") b/\1$")
ADVISORIES = (
    "88823", "107496", "95692", "95691", "107493", "124709", "121482",
    "107494", "84786", "84785",
)


def verified_patches(inputs):
    plan = json.loads((inputs / "source-plan.json").read_bytes())
    rows = plan["rows"]
    expected = ["CVE-2026-" + suffix for suffix in ADVISORIES]
    if [row["advisory"] for row in rows] != expected:
        raise ValueError("Unexpected correction series")
    patches = inputs / "patches"
    if {path.name for path in patches.iterdir()} != {cve + ".patch" for cve in expected}:
        raise ValueError("Unexpected patch directory")

    result = {}
    for row in rows:
        name = row["advisory"] + ".patch"
        with (patches / name).open("rb") as stream:
            raw = stream.read(128 * 1024 + 1)
        paths = [header.decode("ascii") for header in HEADER.findall(raw)]
        if (not 0 < len(raw) <= 128 * 1024
                or sha256(raw).hexdigest() != row["projection_sha256"]
                or not paths or sorted(paths) != sorted(row["target_paths"])
                or raw.count(b"diff --git ") != len(paths)):
            raise ValueError(f"Patch does not match the reviewed source plan: {name}")
        result["pamolive-" + name] = raw
    return result


def prepare(directory):
    patches = verified_patches(INPUTS)
    series = directory / "series"
    original = series.read_bytes()
    if not original.endswith(b"\n") or any((directory / name).exists() for name in patches):
        raise ValueError("Unexpected pre-existing Debian series")
    for name, raw in patches.items():
        with (directory / name).open("xb") as stream:
            stream.write(raw)
    with series.open("ab") as stream:
        stream.write("".join(name + "\n" for name in patches).encode("ascii"))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Expected a Debian patch directory")
    prepare(Path(sys.argv[1]))
