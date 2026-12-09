"""Export only the two built Debian packages as canonical public DATA.

This is a transport envelope, not a source-to-binary attestation.
"""

import io
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import need, read, write_new  # noqa: E402 -- isolated script path bootstrap
from utf16_boundary_candidate import LOCAL_VERSION  # noqa: E402 -- same pinned siblings

PACKAGES = ("libexpat1", "libexpat1-dev")
MAX_PACKAGE = 32 * 1024**2


def export(package_root, output):
    root = Path(package_root)
    entries = []
    for package, folder in zip(PACKAGES, ("runtime", "sdk"), strict=True):
        name = f"{package}_{LOCAL_VERSION}_amd64.deb"
        entries.append((name, read(root / folder / name, MAX_PACKAGE)))
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:", format=tarfile.USTAR_FORMAT) as archive:
        for name, body in entries:
            member = tarfile.TarInfo(name)
            member.size = len(body)
            member.mode = 0o644
            member.uid = member.gid = member.mtime = 0
            archive.addfile(member, io.BytesIO(body))
    raw = stream.getvalue()
    need(len(raw) <= 1 * 1024**2, "package_export_budget")
    write_new(output, raw, 0o644)


if __name__ == "__main__":
    need(len(sys.argv) == 3, "usage_package_root_new_tar")
    export(*sys.argv[1:])
