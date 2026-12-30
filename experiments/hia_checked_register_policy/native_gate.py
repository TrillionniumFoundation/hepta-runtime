# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Mandatory check of each actual register object, independent of plan selection."""
from hashlib import sha256
import os
from pathlib import Path
import re
import struct
import subprocess

PIN = "5da8f3ba469cc3e9d0cb2d29795a207b1e561a92cf830b2a98cc73e6fa92c955"
FRAME = struct.Struct("<8s7Q")
ABI = (7, 6, 2, 1, 8, 9)


class NativeRefusal(ValueError):
    """A checked register proposal cannot be returned."""


def need(ok):
    if not ok:
        raise NativeRefusal("native register validation failed")


def digest(data):
    return sha256(data).hexdigest()


def parse(data, header, arity, symbol, obj):
    need(len(data) == FRAME.size + len(obj) and data[FRAME.size:] == obj)
    magic,argc,width,extent,size,count,ready,flags = FRAME.unpack_from(data)
    need(magic == b"HIAOKR01" and argc == arity and width == len(symbol) and extent == len(obj))
    need(1 <= size <= 769 and 2 <= count <= 129 and flags in (0,1,2))
    inputs = 1 | sum(1 << r for r in ABI[:arity])
    need(ready & inputs == inputs and not (ready & ~0xfc7))
    return dict(receipt_sha256=digest(data), header_sha256=digest(header),
                text_bytes=size, instructions=count, defined_mask=ready, condition_class=flags)


def match(receipt, stats):
    need(all(receipt[key] == stats[key] for key in ("text_bytes","instructions")))


class Gate:
    def __init__(self):
        self.path = Path(__file__).resolve().with_name("hia-reg-check")
        self.identity()

    def identity(self):
        st = self.path.lstat()
        folder = self.path.parent.stat()
        need(self.path.is_file() and not self.path.is_symlink() and st.st_uid == folder.st_uid == os.getuid())
        need(not folder.st_mode & 0o077 and not st.st_mode & 0o222 and os.access(self.path,os.X_OK))
        need(digest(self.path.read_bytes()) == PIN)
        return PIN

    def inspect(self, arity, symbol, obj):
        # The expected interface comes from the admitted original Core, never from a proposal header.
        need(type(arity) is int and 1 <= arity <= 6 and type(symbol) is str
             and re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,62}",symbol) and 560 <= len(obj) <= 1600)
        header = f"HIAREG01 {arity} {symbol}\n".encode("ascii")
        self.identity()
        p = subprocess.run([self.path], input=header+obj, capture_output=True, timeout=5,
                           cwd=self.path.parent, env={"PATH":"","LC_ALL":"C"}, check=False)
        need(p.returncode == 0 and not p.stderr)
        return parse(p.stdout, header, arity, symbol, obj)
