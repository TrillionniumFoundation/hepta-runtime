# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Verify a cross object and transport its exact text to the Linux leaf model."""
from hashlib import sha256
import struct

from experiments.hia_u8_leaf import check as base

ANDROID = "aarch64-linux-android"
WINDOWS = "aarch64-pc-windows-msvc"
EXTRA = (ANDROID, WINDOWS)
TARGETS = base.TARGETS + EXTRA
need = base.need


def frame(target, proposal):
    need(type(target) is str and target in TARGETS, "target")
    raw = base.frame(TARGETS[0], proposal)
    return raw[:8] + bytes([TARGETS.index(target)]) + raw[9:]


def coff_text(data):
    """One .text section and a short external name. No relocations or auxiliary records."""
    need(type(data) is bytes and len(data) in (94, 98, 102, 106), "COFF size")
    size = len(data) - 64 - 22
    end = 64 + size
    need(struct.unpack_from("<HHIIIHH", data) == (0xaa64, 1, 0, end, 1, 0, 0), "ARM64 COFF header")
    need(struct.unpack_from("<8s6I2HI", data, 20) ==
         (b".text\0\0\0", 0, 0, size, 64, 0, 0, 0, 0, 0x60500020), "executable read-only section")
    need(data[60:64] == bytes(4), "COFF alignment")
    need(struct.unpack_from("<8sIhHBBI", data, end) ==
         (b"calc\0\0\0\0", 0, 1, 32, 2, 0, 4), "calc function and empty string table")
    return data[64:end]


def inspect_cross(target: str, data: bytes, proposal: dict, linux: bytes) -> dict:
    """Return the prior Linux proof inputs plus exact cross-object evidence."""
    need(type(target) is str and target in EXTRA, "cross target")
    ref = base.inspect_leaf(TARGETS[0], linux, proposal)
    if target == ANDROID:
        need(type(data) is bytes and data == linux, "Android/ELF identity")
        text = base.elf_text(data, ref["text_bytes"])
    else:
        text = coff_text(data)
    need(text == linux[64:64+ref["text_bytes"]], "Linux text identity")
    words = struct.unpack("<" + "I" * (len(text)//4), text)
    need(words == ref["words"] and 2 <= len(words) <= 5 and words[-1] == 0xd65f03c0, "leaf")
    ops = [base.decode(w) for w in words[:-1]]
    # A write to W0 clears X0[63:32]. Its value must be a masked byte or a byte MOVZ.
    need(ops[-1][0] in ("low8", "normalize", "const"), "explicit W0 result")
    for upper in (0x01010100, 0x80000000, 0xa5a5a500):
        need(bytes(base.execute(ops, upper | x) for x in range(256)) == ref["values"], "dirty W0")
    return dict(ref, target=target, object_sha256=sha256(data).hexdigest(),
                linux_sha256=ref["object_sha256"], text_equal=True,
                input_bits=8, zero_extended_to=64, stack_bytes=0)
