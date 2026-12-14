"""Borrowed-buffer host adapter for the separately compiled HIA FP32 patch.

This adapter owns allocation and FFI. It never validates patch semantics or
changes candidate parameter bytes itself; those operations happen in HIA.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
from pathlib import Path
import struct

INVALID_EXTENT, INVALID_ORDER, INVALID_INDEX = 0xffffffff, 0xfffffffe, 0xfffffffd
STALE_WORD, NONFINITE_WORD, INVALID_WORD_WIDTH = 0xfffffffc, 0xfffffffb, 0xfffffffa
MAX_BASE, MAX_PATCH = 65536, 393216


def sha(data):
    return hashlib.sha256(data).hexdigest()


def words(values):
    return b"".join(struct.pack("<I", value) for value in values)


def patch(records):
    return b"".join(struct.pack("<QQQ", *record) for record in records)


def unpack_words(data):
    return [item[0] for item in struct.iter_unpack("<I", data)]


class NativePatchF32:
    def __init__(self, target: Path):
        self.target = target.resolve(strict=True)
        self.receipt = json.loads((self.target / "build.json").read_bytes())
        image = self.target / "word_patch_f32.so"
        if sha(image.read_bytes()) != self.receipt["build"]["artifact_sha256"]:
            raise ValueError("native binary32 patch image changed")
        if self.receipt["contract"]["base_word_bytes"] != 4:
            raise ValueError("wrong native word width")
        self.lib = ctypes.CDLL(str(image))
        self.fn = getattr(self.lib, self.receipt["entry"])
        self.fn.argtypes = [ctypes.c_void_p, ctypes.c_uint64] * 3
        self.fn.restype = ctypes.c_uint64

    def raw(self, base: bytes, edits: bytes, output_size: int | None = None):
        size = len(base) if output_size is None else output_size
        if size < 0:
            raise ValueError("cannot allocate a negative extent")
        base_buffer = ctypes.create_string_buffer(base, max(1, len(base)))
        edits_buffer = ctypes.create_string_buffer(edits, max(1, len(edits)))
        output = ctypes.create_string_buffer(b"\xa5" * size, max(1, size))
        before = (base_buffer.raw, edits_buffer.raw)
        status = int(self.fn(base_buffer, len(base), edits_buffer, len(edits), output, size))
        if before != (base_buffer.raw, edits_buffer.raw):
            raise AssertionError("native binary32 primitive changed an input buffer")
        return status, output.raw[:size]

    def apply(self, base: bytes, edits: bytes):
        status, out = self.raw(base, edits)
        if status != len(base):
            raise ValueError("native binary32 patch refused with status " + hex(status))
        return out
