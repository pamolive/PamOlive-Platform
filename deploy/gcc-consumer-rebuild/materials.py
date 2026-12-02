"""Lock the Debian inputs for the APT, ICU and HarfBuzz rebuilds."""

import argparse
import hashlib
import json
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from urllib.request import HTTPRedirectHandler, build_opener

DEBIAN = "https://deb.debian.org/debian/"
LOCK = Path(__file__).with_name("materials.lock")
POOL_PATH = re.compile(r"pool/main/[a-z0-9+.-]+/[a-z0-9+.-]+/[A-Za-z0-9_.+~-]+")
SHA256 = re.compile(r"[0-9a-f]{64}")
BUILD_COUNTS = {"apt": 107, "icu": 51, "harfbuzz": 167}
SOURCES = {
    "apt-source": {"apt_3.0.4.dsc", "apt_3.0.4.tar.xz"},
    "icu-source": {
        "icu_76.1-4.dsc",
        "icu_76.1-4.debian.tar.xz",
        "icu_76.1.orig.tar.gz",
        "icu_76.1.orig.tar.gz.asc",
    },
    "harfbuzz-source": {
        "harfbuzz_10.2.0-1+deb13u1.dsc",
        "harfbuzz_10.2.0-1+deb13u1.debian.tar.xz",
        "harfbuzz_10.2.0.orig.tar.xz",
    },
    "fixed-sdk": {"libstdc++-14-dev_14.4.0-4_amd64.deb"},
}


@dataclass(frozen=True)
class Material:
    scopes: tuple[str, ...]
    path: str
    sha256: str
    size: int

    @property
    def filename(self):
        return PurePosixPath(self.path).name


def load_materials(lock=LOCK):
    materials = {}
    scopes = Counter()
    for line in lock.read_text(encoding="ascii").splitlines():
        groups, digest, length, path = line.split()
        roles = tuple(groups.split(","))
        if (
            not SHA256.fullmatch(digest)
            or not POOL_PATH.fullmatch(path)
            or any(part in (".", "..") for part in path.split("/"))
            or not re.fullmatch(r"[1-9][0-9]{0,7}", length)
            or not 1 <= int(length) <= 64 * 1024**2
            or roles != tuple(sorted(set(roles)))
        ):
            raise ValueError("Invalid material identity in GCC consumer lock")
        material = Material(roles, path, digest, int(length))
        if material.filename in materials:
            raise ValueError(f"Duplicate material in GCC consumer lock: {material.filename}")
        if set(roles) <= BUILD_COUNTS.keys():
            if not material.filename.endswith(("_all.deb", "_amd64.deb")):
                raise ValueError(f"Invalid build dependency: {material.filename}")
        elif len(roles) != 1 or material.filename not in SOURCES.get(roles[0], ()):
            raise ValueError(f"Invalid source or SDK archive: {material.filename}")
        scopes.update(roles)
        materials[material.filename] = material
    expected_scopes = BUILD_COUNTS | {role: len(names) for role, names in SOURCES.items()}
    if len(materials) != 227 or scopes != expected_scopes:
        raise ValueError("Incomplete material set in GCC consumer lock")
    return materials


def verify_material(material, directory):
    path = directory / material.filename
    if path.is_symlink() or not path.is_file() or path.stat().st_size != material.size:
        raise ValueError(f"Incorrect size or file type: {material.filename}")
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if digest != material.sha256:
        raise ValueError(f"Incorrect digest: {material.filename}")
    return path


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError(f"Unexpected redirect for {req.full_url}")


def acquire(materials, directory):
    directory.mkdir(exist_ok=True)
    if directory.is_symlink() or any(directory.iterdir()):
        raise ValueError("Expected an empty material directory")
    opener = build_opener(NoRedirect())
    for material in materials.values():
        with opener.open(DEBIAN + material.path, timeout=40) as response:
            data = response.read(material.size + 1)
        if len(data) != material.size or hashlib.sha256(data).hexdigest() != material.sha256:
            raise ValueError(f"Downloaded material differs: {material.filename}")
        with (directory / material.filename).open("xb") as stream:
            stream.write(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("acquire", "verify"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    materials = load_materials()
    if args.command == "acquire":
        acquire(materials, args.directory)
    if args.directory.is_symlink() or {
        path.name for path in args.directory.iterdir()
    } != materials.keys():
        raise ValueError("Unexpected material directory contents")
    for material in materials.values():
        verify_material(material, args.directory)
    print(json.dumps({
        "materials_verified": len(materials),
        "bytes": sum(row.size for row in materials.values()),
    }))


if __name__ == "__main__":
    main()
