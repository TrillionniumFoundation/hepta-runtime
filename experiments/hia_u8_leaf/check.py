# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check the leaf object as data. Never load or execute it."""
from hashlib import sha256
import struct

from experiments.hia_u8_apple.check import _layout

TARGETS = ("aarch64-unknown-linux-gnu", "arm64-apple-macos13", "arm64-apple-ios16.0")


def need(ok, why):
    if not ok:
        raise ValueError(why)


def frame(target, proposal):
    need(type(target) is str and target in TARGETS, "target")
    need(type(proposal) is dict and set(proposal) == {"shape", "multiplier", "offset"}, "proposal")
    shape = proposal["shape"]
    m, b = proposal["multiplier"], proposal["offset"]
    need(type(m) is int and type(b) is int and 0 <= m <= 255 and 0 <= b <= 255, "bytes")
    need(type(shape) is str and (shape == "affine" or (shape == "square" and m == 0)), "shape")
    return b"U8LEAF01" + bytes([TARGETS.index(target), int(shape == "square"), m, b]) + bytes(4)


def contract(proposal):
    """Symbolic recipe, not an instruction encoder."""
    m, b = proposal["multiplier"], proposal["offset"]
    if proposal["shape"] == "square":
        ops = [("square",)]
    elif m == 0:
        return [("const", b)]
    elif m == 1:
        return [("plus", b), ("low8",)] if b else [("same",)]
    elif (m-1) & (m-2) == 0:
        ops = [("shift_add", (m-1).bit_length() - 1)]
    else:
        ops = [("literal", m), ("multiply",)]
    if b:
        ops.append(("bias", b))
    return ops + [("low8",)]


def elf_text(data, size):
    end = 64 + size
    sym = (end + 7) & ~7
    strings = sym + 48
    table = strings + 40
    need(len(data) == table + 320, "ELF extent")
    need(struct.unpack_from("<16sHHIQQQIHHHHHH", data) == (
        b"\x7fELF\x02\x01\x01" + bytes(9), 1, 183, 1, 0, 0, table, 0, 64, 0, 0, 64, 5, 4), "ET_REL")
    need(not any(data[end:sym+24]), "ELF padding")
    need(struct.unpack_from("<IBBHQQ", data, sym+24) == (1, 18, 0, 1, 0, size), "calc function")
    need(data[strings:table] == b"\0calc\0\0.text\0.symtab\0.strtab\0.shstrtab\0\0", "names")
    need(list(struct.iter_unpack("<IIQQQQIIQQ", data[table:])) == [
        (0,)*10, (1, 1, 6, 0, 64, size, 0, 0, 4, 0),
        (7, 2, 0, 0, sym, 48, 3, 1, 8, 24),
        (15, 3, 0, 0, strings, 6, 0, 0, 1, 0),
        (23, 3, 0, 0, strings+6, 33, 0, 0, 1, 0)], "ELF sections")
    return data[64:end]


def decode(word):
    fixed = {0x1b007c08: "square", 0x1b007d08: "multiply",
             0x12001d00: "low8", 0x12001c00: "normalize"}
    if word in fixed:
        return (fixed[word],)
    for base, shift, bits, name in (
        (0x52800000, 5, 8, "const"), (0x52800008, 5, 8, "literal"),
        (0x11000008, 10, 8, "plus"), (0x11000108, 10, 8, "bias"),
        (0x0b000008, 10, 3, "shift_add"),
    ):
        mask = ((1 << bits)-1) << shift
        if word & ~mask == base:
            return (name, (word & mask) >> shift)
    raise ValueError("word outside the admitted leaf subset")


def execute(ops, x):
    w0, w8 = x, None
    for op in ops:
        kind = op[0]
        if kind == "normalize":
            w0 &= 255
        elif kind == "low8":
            w0 = w8 & 255
        elif kind == "const":
            w0 = op[1]
        elif kind == "literal":
            w8 = op[1]
        elif kind == "square":
            w8 = w0 * w0
        elif kind == "multiply":
            w8 *= w0
        elif kind == "plus":
            w8 = w0 + op[1]
        elif kind == "bias":
            w8 += op[1]
        elif kind == "shift_add":
            w8 = w0 + (w0 << op[1])
        else:
            raise ValueError("unsupported operation")
        if w8 is not None:
            w8 &= 0xffffffff
    return w0


def inspect_leaf(target: str, data: bytes, proposal: dict) -> dict:
    packet = frame(target, proposal)
    spec = contract(proposal)
    if spec == [("same",)]:
        spec = [("normalize",)] if target == TARGETS[0] else []
    size = 4 * (len(spec)+1)
    need(type(data) is bytes and 352 <= len(data) <= 496, "bounded object")
    if target == TARGETS[0]:
        text = elf_text(data, size)
    else:
        text = _layout(data, size, packet[8], 13 if packet[8] == 1 else 16)
    words = struct.unpack("<" + "I" * (size//4), text)
    need(words[-1] == 0xd65f03c0, "RET X30")
    ops = [decode(word) for word in words[:-1]]
    need(spec == ops, "proposal and instruction sequence disagree")
    values = bytes(execute(ops, x) for x in range(256))
    m, b = proposal["multiplier"], proposal["offset"]
    want = bytes(((m*x if packet[9] == 0 else x*x)+b) % 256 for x in range(256))
    need(want == values, "all u8 values")
    if target == TARGETS[0]:
        need(values == bytes(execute(ops, 0xffffff00 | x) for x in range(256)), "dirty argument")
    return dict(target=target, words=words, values=values, instructions=len(words),
                object_sha256=sha256(data).hexdigest(), text_sha256=sha256(text).hexdigest(),
                text_bytes=size, text_offset=64 if packet[8] == 0 else 320,
                apple_requires_zero_extended_argument=(packet[8] != 0))
