"""Bounded extraction of the reviewed ACL binary package for image evidence."""

import hashlib
import io
import lzma
import tarfile

PACKAGE_PATH = "/usr/share/pamolive/acl-source/libacl1_2.4.0-1_amd64.deb"
PACKAGE_SHA256 = "c85883275271abecdeb11843d40a94ce27f546d1467abfc5bee32c05e42236ff"
ELF_PATH = "/usr/lib/x86_64-linux-gnu/libacl.so.1.2.2400"
SONAME_PATH = "/usr/lib/x86_64-linux-gnu/libacl.so.1"
VERSION = "2.4.0-1"


def require(condition, code):
    if not condition:
        raise ValueError(code)


def package_elf(raw):
    """Return the versioned ELF from the exact pinned Debian ar archive."""
    require(type(raw) is bytes and 0 < len(raw) <= 2 * 1024**2
            and raw.startswith(b"!<arch>\n"), "acl_deb_archive")
    require(hashlib.sha256(raw).hexdigest() == PACKAGE_SHA256, "acl_deb_hash")
    members = {}
    cursor = 8
    while cursor < len(raw):
        require(cursor + 60 <= len(raw), "acl_deb_header")
        header = raw[cursor:cursor + 60]
        require(header[58:] == b"`\n", "acl_deb_header")
        try:
            name = header[:16].decode("ascii").strip().rstrip("/")
            size_text = header[48:58].decode("ascii").strip()
        except UnicodeError as exc:
            raise ValueError("acl_deb_header") from exc
        require(size_text.isdigit() and name in
                {"debian-binary", "control.tar.xz", "data.tar.xz"}
                and name not in members, "acl_deb_member")
        size = int(size_text)
        start, end = cursor + 60, cursor + 60 + size
        require(0 < size <= 2 * 1024**2 and end <= len(raw), "acl_deb_size")
        members[name] = raw[start:end]
        cursor = end + size % 2
        require(cursor <= len(raw) and (size % 2 == 0 or raw[end:cursor] == b"\n"),
                "acl_deb_padding")
    require(set(members) == {"debian-binary", "control.tar.xz", "data.tar.xz"}
            and members["debian-binary"] == b"2.0\n", "acl_deb_members")
    wanted_file = "." + ELF_PATH
    wanted_link = "." + SONAME_PATH
    elf, link_seen = None, False
    count, total = 0, 0
    try:
        with tarfile.open(fileobj=io.BytesIO(members["data.tar.xz"]), mode="r|xz") as stream:
            for item in stream:
                count += 1
                total += item.size
                require(count <= 512 and total <= 16 * 1024**2 and
                        0 <= item.size <= 16 * 1024**2, "acl_deb_tar_budget")
                if item.name == wanted_link:
                    require(not link_seen and item.issym() and
                            item.linkname == ELF_PATH.rsplit("/", 1)[-1], "acl_deb_link")
                    link_seen = True
                if item.name != wanted_file:
                    continue
                require(elf is None and item.isfile() and
                        64 <= item.size <= 8 * 1024**2, "acl_deb_elf")
                source = stream.extractfile(item)
                require(source is not None, "acl_deb_elf")
                elf = source.read(item.size + 1)
                require(len(elf) == item.size, "acl_deb_elf")
    except (tarfile.TarError, EOFError, lzma.LZMAError, OSError) as exc:
        raise ValueError("acl_deb_tar") from exc
    require(elf is not None and link_seen and elf[:6] == b"\x7fELF\x02\x01" and
            int.from_bytes(elf[18:20], "little") == 62, "acl_deb_elf_missing")
    return elf
