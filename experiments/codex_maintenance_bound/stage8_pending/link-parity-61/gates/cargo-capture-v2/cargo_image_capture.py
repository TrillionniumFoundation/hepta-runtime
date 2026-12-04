"""Capture normal Cargo cache aliases before making an independent immutable image."""
from __future__ import annotations
import os
from pathlib import Path
import re
import stat

def identity(value):
    return [value.st_dev, value.st_ino, value.st_mode, value.st_nlink,
        value.st_uid, value.st_gid, value.st_size, value.st_mtime_ns, value.st_ctime_ns]

def require(ok, message):
    if not ok:
        raise ValueError(message)

def _links(image, debug, expected):
    require(debug.is_absolute() and debug.resolve(strict=True) == debug
        and image == debug / "codex-maintenance-inspect", "unexpected Cargo image path")
    directories = []
    for directory in (debug, debug / "deps"):
        value = directory.lstat()
        require(stat.S_ISDIR(value.st_mode) and value.st_uid == os.getuid()
            and not value.st_mode & 0o022 and directory.resolve(strict=True) == directory,
            "unsafe Cargo cache directory")
        directories.append({"path": str(directory), "dev": value.st_dev,
            "inode": value.st_ino, "mode": value.st_mode, "uid": value.st_uid, "gid": value.st_gid})
    require(stat.S_ISREG(expected.st_mode) and expected.st_uid == os.getuid()
        and expected.st_nlink in (1, 2) and expected.st_mode & 0o111
        and not expected.st_mode & 0o022 and 0 < expected.st_size < (4 << 30),
        "unsafe Cargo cache image")
    aliases = []
    for directory in (debug, debug / "deps"):
        for entry in os.scandir(directory):
            allowed_name = (directory == debug and entry.name == image.name) or (
                directory == debug / "deps"
                and re.fullmatch(r"codex_maintenance_inspect-[0-9a-f]{16}", entry.name) is not None)
            if not allowed_name:
                continue
            try:
                value = entry.stat(follow_symlinks=False)
            except FileNotFoundError:
                continue
            if (value.st_dev, value.st_ino) == (expected.st_dev, expected.st_ino):
                require(identity(value) == identity(expected), "Cargo alias identity changed")
                aliases.append({"path": entry.path, "identity": identity(value)})
    aliases.sort(key=lambda row: row["path"])
    require(len(aliases) == expected.st_nlink
        and sum(row["path"] == str(image) for row in aliases) == 1,
        "unlocated or unexpected Cargo image hard link")
    require(identity(image.lstat()) == identity(expected), "Cargo image pathname changed")
    return {"directories": directories, "aliases": aliases}

def capture(image: Path, debug: Path):
    """Read all original bytes; no cache entry is modified or executed."""
    image, debug = Path(image), Path(debug)
    descriptor = os.open(image, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(descriptor)
        binding = _links(image, debug, before)
        raw = bytearray()
        while len(raw) <= before.st_size:
            chunk = os.read(descriptor, min(1 << 20, before.st_size + 1 - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
        require(len(raw) == before.st_size and identity(os.fstat(descriptor)) == identity(before),
            "Cargo image bytes or descriptor identity changed")
        require(_links(image, debug, before) == binding, "Cargo image alias binding changed")
        return bytes(raw), {"identity": identity(before), **binding,
            "all_links_located_in_original_cache": True, "file_modified": False}
    finally:
        os.close(descriptor)
