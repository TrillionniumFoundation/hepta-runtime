# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Small create-only control files; no model, native or process operations."""
import hashlib
import json
import os
import stat
from pathlib import Path

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def canonical(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True,
                       allow_nan=False) + "\n").encode("ascii")

def directory_sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def new_directory(path):
    path = Path(path)
    path.mkdir(parents=False, exist_ok=False)
    directory_sync(path.parent)
    directory_sync(path)
    return path

def write_new(path, raw):
    with Path(path).open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    directory_sync(Path(path).parent)
    if Path(path).read_bytes() != raw:
        raise ValueError("create-only readback differs")
    return {"bytes":len(raw), "sha256":sha(raw)}

def write_json(path, value):
    return write_new(path, canonical(value))

def checked(path, expected, maximum):
    path = Path(path)
    if path.is_symlink():
        raise ValueError("source symlink refused")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        a = os.fstat(stream.fileno())
        if not stat.S_ISREG(a.st_mode) or a.st_nlink != 1 or a.st_size > maximum:
            raise ValueError("bounded single-link source required")
        raw = stream.read(maximum + 1)
        b = os.fstat(stream.fileno())
    def ident(s):
        return (s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    if ident(a) != ident(b) or ident(a) != ident(path.stat()):
        raise ValueError("source observation changed")
    if {"bytes":len(raw),"sha256":sha(raw)} != expected:
        raise ValueError("exact source identity differs: " + path.name)
    return raw

def verify_source(source, protocol_raw, expected_protocol_sha):
    if sha(protocol_raw) != expected_protocol_sha:
        raise ValueError("protocol digest differs")
    protocol = json.loads(protocol_raw)
    if protocol["schema"] != "wsp-hia-domain-owner-qualification-protocol-v1":
        raise ValueError("protocol schema differs")
    for name,pin in protocol["files"].items():
        if name.startswith("/") or ".." in name.split("/"):
            raise ValueError("relative source role required")
        checked(Path(source)/name,pin,1024*1024)
    return protocol
