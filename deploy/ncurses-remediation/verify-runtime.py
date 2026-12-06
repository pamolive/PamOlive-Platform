"""Exercise the installed, hash-pinned infocmp on synthetic terminfo only."""

import hashlib
import os
import pathlib
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
from deploy.ncurses_remediation import adversarial_terminfo  # noqa: E402, I001


VERSION = "6.5+20250216-2+pamolive1"
ELF_SHA256 = "06a15e9ba1dfbe0f1223e10292f0220a9d98d3c3577cd27b025e7c15ab275b39"


def checked_run(command: list[str], *, env: dict[str, str] | None = None) -> bytes:
    result = subprocess.run(
        command, env=env, capture_output=True, timeout=10, check=False
    )
    if result.returncode or len(result.stdout) > 131072 or len(result.stderr) > 131072:
        raise RuntimeError(f"ncurses runtime command failed: {command[0]}")
    return result.stdout


def main() -> None:
    actual_version = checked_run(
        ["dpkg-query", "--show", "--showformat=${Version}", "ncurses-bin"]
    ).decode("ascii")
    if actual_version != VERSION:
        raise RuntimeError("Wrong ncurses-bin version in product image")
    infocmp = pathlib.Path("/usr/bin/infocmp")
    if hashlib.sha256(infocmp.read_bytes()).hexdigest() != ELF_SHA256:
        raise RuntimeError("Product infocmp does not match the reviewed candidate")
    with tempfile.TemporaryDirectory(prefix="pamolive-ncurses-") as temporary:
        root = pathlib.Path(temporary)
        fixture = root / "evil_sgr.ti"
        fixture.write_bytes(adversarial_terminfo())
        database = root / "terminfo"
        checked_run(["/usr/bin/tic", "-x", "-o", str(database), str(fixture)])
        if not (database / "e" / "evil_sgr").is_file():
            raise RuntimeError("Synthetic terminfo was not compiled")
        environment = os.environ.copy()
        environment["TERMINFO"] = str(database)
        result = checked_run([str(infocmp), "-i", "evil_sgr"], env=environment)
        if not result:
            raise RuntimeError("Product infocmp returned no synthetic output")
    print("Reviewed ncurses-bin ELF and synthetic infocmp -i runtime passed")


if __name__ == "__main__":
    main()
