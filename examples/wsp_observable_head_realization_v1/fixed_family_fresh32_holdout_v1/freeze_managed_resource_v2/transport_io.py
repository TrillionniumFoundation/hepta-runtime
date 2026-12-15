# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Bounded byte transport only. No checkpoint, NumPy, RNG, or provider imports."""
from pathlib import Path, PurePosixPath
import hashlib, json, os, stat

def need(ok, message):
    if not ok:
        raise ValueError(message)

def ident(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def canonical(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()

def parse(raw):
    def pairs(rows):
        out = {}
        for key, value in rows:
            need(key not in out, "duplicate JSON key")
            out[key] = value
        return out
    def nonfinite(_):
        raise ValueError("nonfinite JSON constant")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=nonfinite)

def token(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns)

def version(s):
    return {"dev": s.st_dev, "ino": s.st_ino, "mode": s.st_mode,
            "bytes": s.st_size, "mtime_ns": s.st_mtime_ns, "ctime_ns": s.st_ctime_ns}

def no_links(path):
    path = Path(path)
    need(path.is_absolute() and str(path) == str(Path(os.path.normpath(str(path)))), "absolute normalized path")
    for part in [*reversed(path.parents), path]:
        if part.exists() or part.is_symlink():
            need(not part.is_symlink(), "no path-component symlink")
    return path

def read(path, cap, pin=None):
    p = no_links(path)
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= cap, "bounded regular file")
        with os.fdopen(os.dup(fd), "rb") as stream:
            raw = stream.read(cap + 1)
        after = os.fstat(fd)
        need(token(before) == token(after) == token(p.lstat()) and len(raw) == before.st_size,
             "stable complete source bytes")
        if pin is not None:
            need(ident(raw) == pin, "exact whole-file identity")
        return raw, version(before)
    finally:
        os.close(fd)

def syncdir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def mkdir(path):
    p = no_links(path)
    p.mkdir(mode=0o700, parents=False, exist_ok=False)
    syncdir(p.parent)
    syncdir(p)

def put(path, raw):
    p = no_links(path)
    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    no_links(p.parent)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    syncdir(p.parent)
    return ident(raw)

def safe(name):
    p = PurePosixPath(name)
    need(type(name) is str and bool(name) and "\\" not in name and "\0" not in name
         and not p.is_absolute() and str(p) == name
         and all(x not in ("", ".", "..") for x in p.parts), "safe regular member")
    return name
