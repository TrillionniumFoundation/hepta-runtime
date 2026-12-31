# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind Android ELF and Windows ARM64 COFF to a checked Linux u8 function."""
from hashlib import sha256
from struct import pack, pack_into, unpack_from

from check import inspect_object

ANDROID = "aarch64-linux-android"
WINDOWS = "aarch64-pc-windows-msvc"


def _need(ok, label):
    if not ok:
        raise ValueError(label)


def _elf(original, code):
    # Preserve checked ET_REL metadata, shift all three tables and both sizes.
    n = len(code)
    sym = (64 + n + 7) & ~7
    old = unpack_from("<Q", original, 40)[0]
    new = sym + 88
    data = bytearray(original[:64] + code + bytes(sym - 64 - n) + original[old - 88:])
    pack_into("<Q", data, 40, new)
    pack_into("<Q", data, sym + 40, n)
    pack_into("<Q", data, new + 64 + 32, n)
    for i, start in enumerate((sym, sym + 48, sym + 54), 2):
        pack_into("<Q", data, new + i * 64 + 24, start)
    return bytes(data)


def _coff(code):
    # Exactly one function. Require .pdata entries for .text and .xdata only.
    def section(name, size, pos, reloc=0, count=0, flags=0x40300040):
        return pack("<8sIIIIIIHHI", name, 0, 0, size, pos, reloc, 0, count, 0, flags)

    def symbol(name, index, kind=0, storage=3):
        return pack("<8sIHHBB", name, 0, index, kind, storage, 0)

    n = len(code)
    words = n // 4
    x = 140 + n
    hdr = pack("<HHIIIHH", 0xaa64, 3, 0, x + 44, 3, 0, 0)
    sections = (section(b".text", n, 140, flags=0x60500020)
                + section(b".xdata", 16, x)
                + section(b".pdata", 8, x + 16, x + 24, 2))
    # One epilog scope. The final three instructions start at index words-3.
    unwind = pack("<II", 0x10400000 | words, 0x00c00000 | (words - 3))
    unwind += bytes.fromhex("e3c100e181e4e3e3")
    pdata = bytes(8) + pack("<IIHIIH", 0, 0, 2, 4, 1, 2)
    symbols = symbol(b".text", 1) + symbol(b".xdata", 2) + symbol(b"calc", 1, 0x20, 2)
    return hdr + sections + code + unwind + pdata + symbols + pack("<I", 4)


def compare_other(target, linux, obj):
    """Check the complete object as data and report which words were compared."""
    _need(type(obj) is bytes and len(obj) <= 1152, "object limit")
    image = inspect_object(linux)
    # Exclude SUB+STR and LDR+ADD+RET, retaining all arithmetic and the result load.
    middle = linux[72:64 + image["text_bytes"] - 12]
    if target == ANDROID:
        code = bytes.fromhex("ff0740d1 fd7b00a9 fd030091") + middle
        code += bytes.fromhex("fd7b40a9 ff074091 c0035fd6")
        _need(obj == _elf(linux, code), "Android ELF relation")
        offset, frame, stack = 64, "aapcs64-fp-lr", 4096
    elif target == WINDOWS:
        # STP X29,X30,[SP,#-16]! then MOV X29,SP. Touch the local page.
        code = bytes.fromhex("fd7bbfa9 fd030091 ff0740d1 ff0300f9") + middle
        code += bytes.fromhex("bf030091 fd7bc1a8 c0035fd6")
        _need(obj == _coff(code), "ARM64 COFF relation")
        offset, frame, stack = 140, "win64-fp-lr", 4112
    else:
        raise ValueError("target")
    _need(obj[offset:offset + len(code)] == code, "section content")
    return dict(target=target, sha256=sha256(obj).hexdigest(), text=sha256(code).hexdigest(),
                textOffset=offset, textBytes=len(code), stackBytes=stack, frame=frame,
                linux=image["elf_sha256"], sharedBytes=len(middle))
