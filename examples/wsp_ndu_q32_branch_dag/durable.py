"""Create-only records and fsynced append ledgers; no scientific imports."""
import hashlib
import json
import os
from pathlib import Path


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def fsync_directory(path):
    descriptor = os.open(Path(path), os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def new_directory(path):
    path = Path(path)
    if not path.is_absolute() or path.parent.is_symlink():
        raise ValueError("absolute attempt with regular existing parent required")
    parent = path.parent.resolve(strict=True)
    path = parent / path.name
    path.mkdir(mode=0o700, exist_ok=False)
    fsync_directory(path)
    fsync_directory(parent)
    return path


def write_bytes(path, raw):
    with Path(path).open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    fsync_directory(Path(path).parent)


def write_json(path, value):
    write_bytes(path, (json.dumps(value, sort_keys=True, indent=2,
                                 allow_nan=False) + "\n").encode("utf-8"))


def append_json(path, value):
    path = Path(path)
    if path.is_symlink():
        raise ValueError("ledger must not be a symlink")
    was_present = path.exists()
    descriptor = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        raw = (json.dumps(value, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
        with os.fdopen(descriptor, "ab", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(descriptor)
    finally:
        os.close(descriptor)
    if not was_present:
        fsync_directory(path.parent)
