"""Bounded local-only file and JSON primitives; no native or model imports."""
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat


class NotReady(ValueError):
    pass


class Conflict(ValueError):
    pass


class Indeterminate(ValueError):
    pass


class FinalizationFailure(RuntimeError):
    def __init__(self, details):
        super().__init__(details["status"])
        self.details = details


def need(value, reason):
    if not value:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def parse(raw, cap=1048576):
    need(isinstance(raw, bytes) and len(raw) <= cap, "JSON_BYTE_LIMIT")
    def pairs(items):
        out = {}
        for key, value in items:
            need(key not in out, "DUPLICATE_JSON_KEY")
            out[key] = value
        return out
    def nonfinite(value):
        raise ValueError("NONFINITE_JSON")
    def finite_float(value):
        number = float(value)
        need(math.isfinite(number), "NONFINITE_JSON")
        return number
    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                      parse_constant=nonfinite, parse_float=finite_float)


def keys(value, expected, reason="UNKNOWN_OR_MISSING_FIELD"):
    need(isinstance(value, dict) and set(value) == set(expected), reason)


def digest(value):
    need(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) is not None
         and value != "0" * 64, "SHA256_IDENTITY")
    return value


def basename(name):
    need(isinstance(name, str) and name not in ("", ".", "..") and
         "/" not in name and "\\" not in name and "\x00" not in name, "BASENAME_REQUIRED")
    return name


def absolute(path):
    need(isinstance(path, str) and path.startswith("/") and
         str(Path(path)) == path and ".." not in Path(path).parts, "NORMAL_ABSOLUTE_PATH")
    return Path(path)


def open_dir(path, private=False):
    """Walk all components with directory descriptors and O_NOFOLLOW."""
    p = absolute(str(path))
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        for part in p.parts[1:]:
            nxt = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = nxt
        if private:
            check_private_dir(fd)
        return fd
    except BaseException:
        os.close(fd)
        raise


def check_private_dir(fd):
    s = os.fstat(fd)
    need(stat.S_ISDIR(s.st_mode) and s.st_uid == os.getuid() and
         stat.S_IMODE(s.st_mode) == 0o700, "PRIVATE_OWNED_DIRECTORY_REQUIRED")


def read_at(directory_fd, name, cap, owned=False):
    fd = os.open(basename(name), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                 dir_fd=directory_fd)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
             0 <= before.st_size <= cap, "BOUNDED_SINGLE_REGULAR_FILE")
        if owned:
            need(before.st_uid == os.getuid() and before.st_mode & 0o022 == 0,
                 "OPERATOR_OWNED_FILE_REQUIRED")
        chunks = []
        remaining = before.st_size
        while remaining:
            block = os.read(fd, min(65536, remaining))
            need(bool(block), "SHORT_FILE_READ")
            chunks.append(block)
            remaining -= len(block)
        need(not os.read(fd, 1), "FILE_GREW_DURING_READ")
        after = os.fstat(fd)
        stamp = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        need(stamp(before) == stamp(after), "FILE_CHANGED_DURING_READ")
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_file(path, cap, owned=False):
    path = absolute(str(path))
    fd = open_dir(str(path.parent))
    try:
        return read_at(fd, path.name, cap, owned)
    finally:
        os.close(fd)


def read_bound(path, spec, cap=33554432, owned=False):
    keys(spec, ("bytes", "sha256"))
    need(type(spec["bytes"]) is int and 0 <= spec["bytes"] <= cap, "BOUND_BYTE_LIMIT")
    digest(spec["sha256"])
    raw = read_file(path, spec["bytes"], owned)
    need(len(raw) == spec["bytes"] and sha(raw) == spec["sha256"], "BOUND_FILE_IDENTITY")
    return raw


def write_new_at(directory_fd, name, raw):
    need(isinstance(raw, bytes), "EXACT_OUTPUT_BYTES")
    fd = os.open(basename(name), os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=directory_fd)
    try:
        view = memoryview(raw)
        while view:
            count = os.write(fd, view)
            need(count > 0, "SHORT_FILE_WRITE")
            view = view[count:]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.fsync(directory_fd)


def child_dir(parent_fd, name, create=False):
    name = basename(name)
    if create:
        os.mkdir(name, 0o700, dir_fd=parent_fd)
        os.fsync(parent_fd)
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                 dir_fd=parent_fd)
    try:
        check_private_dir(fd)
        return fd
    except BaseException:
        os.close(fd)
        raise
