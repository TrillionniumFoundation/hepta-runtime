# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Exact wire contract; values are raw words, never float-converted by transport."""
from pathlib import Path
import hashlib
import json
import struct

MAX_U64 = (1 << 64) - 1
SIGN = 1 << 63
EXPONENT = 0x7ff0000000000000
MAGIC = int.from_bytes(b"HQ64BOX1", "little")
HEAD_WORDS = 196
HEAD_BYTES = 1568
HEADER_BYTES = 96
RECORD_BYTES = 40
REQUEST_BYTES = 216
PATCH_BYTES = 72
RESULT_BYTES = 144
BIAS_INDICES = (48, 97, 146)
ACTION_IDS = (1, 2, 3)
INVALID_EXTENT = 0xfffffff1
INVALID_LAYOUT = 0xfffffff2
NONFINITE_WORD = 0xfffffff3
STALE_WORD = 0xfffffff4
REVERSED_BOUNDS = 0xfffffff5
LAYOUT_SHA256 = "88fe5ebb368d71e777198e7041231dffac9220fcd0fbb0c20118c4835ea6bb57"
COMPILER_COMMIT = "4eb5d1242f49745f5bceb2134e2db5f189952478"
FOREIGN_MAX_EXTENT = 2048

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def word_ok(value):
    return type(value) is int and 0 <= value <= MAX_U64

def finite(value):
    return word_ok(value) and value & EXPONENT != EXPONENT

def words(raw):
    if type(raw) is not bytes or len(raw) % 8:
        raise ValueError("whole immutable little-endian words required")
    return struct.unpack("<" + "Q" * (len(raw) // 8), raw)

def pack(values):
    if not all(word_ok(value) for value in values):
        raise ValueError("raw u64 words required; bool/float/out-of-range refused")
    return b"".join(value.to_bytes(8, "little") for value in values)

def layout():
    raw = (Path(__file__).resolve().parent / "LAYOUT.json").read_bytes()
    if sha(raw) != LAYOUT_SHA256:
        raise ValueError("source-layout identity differs")
    return json.loads(raw)

LAYOUT_WORDS = words(bytes.fromhex(LAYOUT_SHA256))
HIA_CONSTANTS = dict(MAX_U64=MAX_U64, SIGN=SIGN, HEAD_BYTES=HEAD_BYTES,
    REQUEST_BYTES=REQUEST_BYTES, RESULT_BYTES=RESULT_BYTES, MAGIC=MAGIC,
    INVALID_EXTENT=INVALID_EXTENT, INVALID_LAYOUT=INVALID_LAYOUT,
    NONFINITE_WORD=NONFINITE_WORD, STALE_WORD=STALE_WORD,
    REVERSED_BOUNDS=REVERSED_BOUNDS,
    LAYOUT_0=LAYOUT_WORDS[0], LAYOUT_1=LAYOUT_WORDS[1],
    LAYOUT_2=LAYOUT_WORDS[2], LAYOUT_3=LAYOUT_WORDS[3])

def request(old, bounds):
    """Three ordered closed machine-word intervals, including signed-zero order."""
    if len(old) != 3 or len(bounds) != 3:
        raise ValueError("exact three fixed continuation biases required")
    header = [MAGIC, 1, 48, 4, 6, 3, 4, 7, *LAYOUT_WORDS]
    rows = []
    for action, index, previous, interval in zip(ACTION_IDS, BIAS_INDICES, old, bounds, strict=True):
        if len(interval) != 2:
            raise ValueError("two endpoints required")
        rows.extend((action, index, previous, interval[0], interval[1]))
    return pack(header + rows)
