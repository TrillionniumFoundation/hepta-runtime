# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Inspect a fixed HIA AArch64 calc(u8) ET_REL profile as data. No native execution."""
from hashlib import sha256
import operator
import struct


_LIMIT = 32
_HEAD = struct.Struct("<16sHHIQQQIHHHHHH")
_SECTION = struct.Struct("<IIQQQQIIQQ")
_SYMBOL = struct.Struct("<IBBHQQ")
_PROLOGUE = (0xD14007FF, 0xF90003FE, 0xD3401C00, 0xF90203E0)
_EPILOGUE = (0xF94003FE, 0x914007FF, 0xD65F03C0)
_ARITHMETIC = {
    0x8B010000: ("int.add.wrap", operator.add),  # ADD X0,X0,X1
    0xCB010000: ("int.sub.wrap", operator.sub),  # SUB X0,X0,X1
    0x9B017C00: ("int.mul.wrap", operator.mul),  # MADD X0,X0,X1,XZR
}


def _need(ok, reason):
    if not ok:
        raise ValueError(reason)


def _text(data):
    # Fixed layout: header, .text, alignment, two symbols, both string
    # tables, a zero byte and exactly five section headers. No relocations.
    _need(type(data) is bytes and 504 <= len(data) <= 1144, "expected bounded ELF bytes")
    table = len(data) - 5 * _SECTION.size
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    _need(_HEAD.unpack_from(data) ==
          (ident, 1, 183, 1, 0, 0, table, 0, 64, 0, 0, 64, 5, 4), "ELF64 LE AArch64 ET_REL")
    sections = list(_SECTION.iter_unpack(data[table:]))
    size = sections[1][5]
    _need(32 <= size <= 32 + 20 * _LIMIT and (size - 32) % 20 == 0, "arithmetic text size")
    sym = (64 + size + 7) & ~7
    strings = sym + 48
    _need(table == strings + 40, "table offsets")
    _need(sections == [
        (0,) * 10,
        (1, 1, 6, 0, 64, size, 0, 0, 4, 0),
        (7, 2, 0, 0, sym, 48, 3, 1, 8, 24),
        (15, 3, 0, 0, strings, 6, 0, 0, 1, 0),
        (23, 3, 0, 0, strings + 6, 33, 0, 0, 1, 0),
    ], "section headers")
    _need(not any(data[64 + size:sym + 24]), "padding and null symbol")
    _need(_SYMBOL.unpack_from(data, sym + 24) == (1, 0x12, 0, 1, 0, size),
          "expected a single global function spanning .text")
    _need(data[strings:table] == b"\0calc\0\0.text\0.symtab\0.strtab\0.shstrtab\0\0",
          "expected calc and exact section names")
    return data[64:64 + size]


def _slot(word, load, register):
    # Unsigned scaled X load/store. Both Rn=SP and the exact Rt are fixed.
    opcode = 0xF94003E0 if load else 0xF90003E0
    _need(word & 0xFFC003FF == opcode | register, "expected frame load or store")
    offset = ((word >> 10) & 0xFFF) * 8
    _need(1024 <= offset and offset + 8 <= 4096 and offset % 16 == 0, "invalid spill slot")
    return (offset - 1024) // 16


def inspect_object(data: bytes) -> dict:
    """Check all bytes, then return the 256-byte table indexed by the low byte of X0.

    operations counts SSA definitions after the argument. Slot 0 is x.
    Only the supported machine shape is established here. Source identity
    and the relation to any requested computation are checked by the caller.
    """
    text = _text(data)
    words = struct.unpack("<" + "I" * (len(text) // 4), text)
    # SUB SP,SP,#4096. Save LR at [SP]. Extract X0[7:0] and save as slot 0.
    _need(words[:4] == _PROLOGUE, "expected calc entry")
    # After loading the result, restore LR, ADD SP,SP,#4096 and RET X30.
    _need(words[-3:] == _EPILOGUE, "expected balanced return")
    slots = [bytes(range(256))]
    decoded = []

    def read(word, register):
        slot = _slot(word, True, register)
        _need(slot < len(slots), "load before definition")
        return slot

    for i in range(4, len(words) - 4, 5):
        a, b, c, d, store = words[i:i + 5]
        _need(_slot(store, False, 0) == len(slots), "expected next SSA slot")
        if a & ~0x1FE0 == 0xD2800000:  # MOVZ X0, #u8
            # MOVK X0, #0 at shifts 16, 32 and 48. The full X0 is in 0..255.
            _need((b, c, d) == (0xF2A00000, 0xF2C00000, 0xF2E00000), "constant high words")
            literal = (a >> 5) & 255
            values = bytes([literal]) * 256
            decoded.append(("const", literal))
        else:
            left, right = read(a, 0), read(b, 1)
            _need(c in _ARITHMETIC and d == 0xD3401C00, "expected wrap arithmetic and UBFM")
            op, function = _ARITHMETIC[c]
            # Low 8 bits of a 64-bit wrapping +, - or * are exactly the
            # corresponding integer result mod 256. UBFM clears the high bits.
            values = bytes(function(x, y) & 255 for x, y in zip(slots[left], slots[right]))
            decoded.append((op, left, right))
        slots.append(values)
    result = read(words[-4], 0)
    return {"values": slots[result], "text_bytes": len(text), "operations": len(decoded),
            "instructions": len(words), "text_sha256": sha256(text).hexdigest(),
            "elf_sha256": sha256(data).hexdigest(), "decoded": tuple(decoded),
            "result_slot": result}
