# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Validate inert x86-64 calc(u8) leaf objects and decode their arithmetic."""
from hashlib import sha256
import struct

LINUX = "x86_64-unknown-linux-gnu"
WINDOWS = "x86_64-pc-windows-msvc"
TARGETS = (LINUX, WINDOWS)


def need(v, why):
    if not v:
        raise ValueError(why)


def frame(target, plan):
    need(type(target) is str and target in TARGETS, "target")
    need(type(plan) is dict and set(plan) == {"shape", "multiplier", "offset"}, "fields")
    op, m, b = plan["shape"], plan["multiplier"], plan["offset"]
    need(type(op) is str and (op == "affine" or (op == "square" and m == 0)), "formula")
    need(all(type(n) is int and 0 <= n <= 255 for n in (m, b)), "coefficient")
    return b"U8X64001" + bytes([TARGETS.index(target), int(op == "square"), m, b]) + bytes(4)


def _elf(data):
    section = struct.Struct("<IIQQQQIIQQ")
    table = len(data) - section.size * 5
    need(struct.unpack_from("<16sHHIQQQIHHHHHH", data) == (
        b"\x7fELF\x02\x01\x01" + bytes(9), 1, 62, 1, 0, 0, table, 0, 64, 0, 0, 64, 5, 4), "ELF header")
    fields = list(section.iter_unpack(data[table:]))
    n = fields[1][5]
    sym = (64 + n + 7) & ~7
    need(3 <= n <= 11 and table == sym + 88, "ELF extents")
    need(fields == [(0,) * 10,
                    (1, 1, 6, 0, 64, n, 0, 0, 4, 0),
                    (7, 2, 0, 0, sym, 48, 3, 1, 8, 24),
                    (15, 3, 0, 0, sym + 48, 6, 0, 0, 1, 0),
                    (23, 3, 0, 0, sym + 54, 33, 0, 0, 1, 0)], "ELF sections")
    need(not any(data[64+n:sym+24]), "ELF padding")
    need(struct.unpack_from("<IBBHQQ", data, sym+24) == (1, 18, 0, 1, 0, n), "ELF calc")
    need(data[sym+48:table] == b"\0calc\0\0.text\0.symtab\0.strtab\0.shstrtab\0\0", "ELF names")
    return data[64:64+n]


def _coff(data):
    sym = len(data)-22
    need(struct.unpack_from("<HHIIIHH", data) == (0x8664, 1, 0, sym, 1, 0, 0), "COFF header")
    section = struct.unpack_from("<8sIIIIIIHHI", data, 20)
    n = section[3]
    need(3 <= n <= 11 and sym == (64+n+7) & ~7, "COFF extents")
    need(section == (b".text\0\0\0", 0, 0, n, 64, 0, 0, 0, 0, 0x60500020), "COFF section")
    need(not any(data[60:64]+data[64+n:sym]), "COFF padding")
    need(struct.unpack_from("<8sIHHBBI", data, sym) ==
         (b"calc\0\0\0\0", 0, 1, 0x20, 2, 0, 4), "COFF calc")
    return data[64:64+n]


def _signed(x):
    return x if x < 128 else x-256


def decode(code, win):
    """Return one fixed leaf recipe. All accepted paths end with RET."""
    need(code[-1:] == b"\xc3", "ret")
    if code == (b"\x0f\xb6\xc1\xc3" if win else b"\x40\x0f\xb6\xc7\xc3"):
        return "zero_extend", 1, 0
    if code[:2] == b"\x31\xc0":
        if len(code) == 3:
            return "zero", 0, 0
        need(len(code) == 5 and code[2] == 0xb0 and code[3] > 0, "constant")
        return "immediate", 0, code[3]
    need(code.endswith(b"\x0f\xb6\xc0\xc3"), "normalize AL")
    body = code[:-4]
    need(len(body) >= 3, "operation")
    if body[0] == 0x8d:
        arg = 1 if win else 7
        if body[1] == 0x40 + arg:
            need(len(body) == 3 and body[2] != 0, "disp8")
            return "lea", 1, _signed(body[2])
        need((len(body), body[1]) in ((3, 4), (4, 0x44)), "SIB form")
        sib = body[2]
        need(sib & 63 == 9*arg and sib >> 6 in (1, 2, 3), "SIB")
        need(len(body) == 3 or body[3] != 0, "redundant displacement")
        return "lea", 1 + (1 << (sib >> 6)), _signed(body[3]) if len(body) == 4 else 0
    if body[:2] == (b"\x6b\xc1" if win else b"\x6b\xc7"):
        need(body[2] not in (0, 1, 3, 5, 9), "noncanonical product")
        rest, op, m = body[3:], "imul8", _signed(body[2])
    else:
        prefix = (b"\x89\xc8" if win else b"\x89\xf8") + b"\x0f\xaf\xc0"
        need(body.startswith(prefix), "square")
        rest, op, m = body[5:], "square", 0
    need(not rest or (len(rest) == 2 and rest[0] == 4 and rest[1] > 0), "ADD AL")
    return op, m, rest[1] if rest else 0


def execute(recipe, argument):
    op, m, add = recipe
    x = argument & 0xffffffff
    if op == "zero_extend":
        return argument & 255
    if op in ("zero", "immediate"):
        return add
    if op == "lea":
        return ((argument*m+add) & 0xffffffff) & 255
    low_product = ((x if op == "square" else m)*x) & 0xffffffff
    return ((low_product & 255) + add) & 255


def inspect_leaf(target, obj, plan):
    packet = frame(target, plan)
    need(type(obj) is bytes and 94 <= len(obj) <= 488, "object size")
    code = _coff(obj) if target == WINDOWS else _elf(obj)
    op, m, add = recipe = decode(code, target == WINDOWS)
    need((int(op == "square"), m % 256, add % 256) == tuple(packet[9:12]), "coefficient binding")
    expected = bytes(((x*x if packet[9] else x*packet[10]) + packet[11]) & 255 for x in range(256))
    for high in (0, 0xffffffffffffff00):
        need(expected == bytes(execute(recipe, high | x) for x in range(256)), "returns")
    return dict(target=target, recipe=recipe, text=code, values=expected, offset=64,
                sha256=sha256(obj).hexdigest(), text_sha256=sha256(code).hexdigest())
