# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Bounded, create-only byte IO. No model, graph recurrence, or native import."""
import gzip
import hashlib
import io
import json
import math
import os
from pathlib import Path
import stat
import struct
from fractions import Fraction

MiB = 1024 * 1024
MAX_FILE = 32 * MiB

def need(condition, message):
    if not condition:
        raise ValueError(message)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def identity(raw):
    return {"bytes": len(raw), "sha256": sha(raw)}

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode()

def unique(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "duplicate JSON key")
        result[key] = value
    return result

def parse(raw):
    return json.loads(raw, object_pairs_hook=unique,
        parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")))

def version(s):
    return ":".join(map(str, (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)))

def checked_read(path, pin, maximum=MAX_FILE, log=None):
    path = Path(path)
    need(path.is_absolute() and os.path.realpath(path) == str(path), "exact non-symlink path")
    need(set(pin) >= {"bytes", "sha256"} and type(pin["bytes"]) is int
         and 0 <= pin["bytes"] <= maximum, "bounded fixed byte identity")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
             and before.st_size == pin["bytes"], "regular singly linked fixed extent")
        raw = stream.read(pin["bytes"] + 1)
        after = os.fstat(stream.fileno())
    need(version(before) == version(after), "file changed during complete read")
    need(identity(raw) == {"bytes": pin["bytes"], "sha256": pin["sha256"]}, "full byte identity differs: " + path.name)
    if log is not None:
        log.append({"path": str(path), **identity(raw), "version": version(after)})
    return raw

def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def new_directory(path):
    path = Path(path)
    need(path.is_absolute() and not path.exists() and not path.is_symlink(), "create-only absolute directory")
    path.mkdir(mode=0o700, parents=False, exist_ok=False)
    fsync_dir(path.parent)
    fsync_dir(path)

def write_new(path, raw, maximum=MAX_FILE):
    path = Path(path)
    need(isinstance(raw, bytes) and len(raw) <= maximum, "bounded output bytes")
    need(path.parent.is_dir() and os.path.realpath(path.parent) == str(path.parent), "stable output parent")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        need(stream.write(raw) == len(raw), "short write")
        stream.flush()
        os.fsync(stream.fileno())
    fsync_dir(path.parent)
    returned = checked_read(path, identity(raw), maximum)
    need(returned == raw, "exact output readback")
    return identity(raw)

def child_path(root, relative):
    need(isinstance(relative, str) and relative and not relative.startswith("/")
         and "\\" not in relative and all(p not in ("", ".", "..") for p in relative.split("/")),
         "fixed safe relative name")
    return Path(root) / relative

def make_parents(path, root):
    path, root = Path(path), Path(root)
    need(path.is_relative_to(root), "task-local path")
    todo = []
    p = path.parent
    while p != root and not p.exists():
        todo.append(p)
        p = p.parent
    need(p.is_dir() and os.path.realpath(p) == str(p), "stable parent chain")
    for p in reversed(todo):
        new_directory(p)

def unzipped_json(raw, counters):
    need(isinstance(raw, bytes) and len(raw) <= 4 * MiB, "bounded original gzip")
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        decoded = stream.read(16 * MiB + 1)
    need(len(decoded) <= 16 * MiB, "original gzip expansion bound")
    counters["evidence_gzip_decodes"] += 1
    counters["evidence_gzip_decoded_bytes"] += len(decoded)
    need(counters["evidence_gzip_decodes"] <= 98
         and counters["evidence_gzip_decoded_bytes"] <= 512 * MiB, "fixed retained evidence decode budget")
    return parse(decoded)

def rational(value):
    need(isinstance(value, str) and 0 < len(value) <= 20000, "bounded exact fraction string")
    x = Fraction(value)
    need(str(x) == value, "canonical rational string")
    return x

def word(value):
    need(type(value) in (int, float) and math.isfinite(value), "finite binary64 value")
    f = float(value)
    need(type(value) is not int or int(f) == value, "exact integer/F64 conversion")
    return struct.pack("<d", f)

def first(scores, mask):
    need(type(scores) is list and len(scores) == 6 and type(mask) is list and len(mask) == 6
         and all(type(x) is bool for x in mask) and any(mask), "six-action legal row")
    for x in scores:
        word(x)
    best = None
    for a in range(6):
        if mask[a] and (best is None or scores[a] > scores[best]):
            best = a
    return best

def checked_sha(path, digest, maximum=262144, log=None):
    p = Path(path)
    size = p.stat().st_size
    return checked_read(p, {"bytes": size, "sha256": digest}, maximum, log)

def read_current(path, maximum=MiB):
    path = Path(path)
    need(path.is_absolute() and os.path.realpath(path) == str(path), "exact current regular path")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size <= maximum,
             "bounded singly linked current file")
        raw = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
    need(version(before) == version(after) and len(raw) == before.st_size, "stable current file read")
    return raw
