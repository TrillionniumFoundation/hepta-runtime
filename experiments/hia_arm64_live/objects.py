# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read back the two HIA ET_REL paths from the single source command."""
from hashlib import sha256
from struct import pack, unpack_from


def require(ok, label):
    if not ok:
        raise ValueError(label)


def digest(data):
    return sha256(data).hexdigest()


def inspect(obj):
    require(456 <= len(obj) <= 4194304, "ELF size")
    table = len(obj)-320
    header = pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01", 1, 183, 1, 0, 0, table,
                  0, 64, 0, 0, 64, 5, 4)
    require(obj[:64] == header and obj[table:table+64] == bytes(64), "AArch64 REL")
    cursor = 64

    def section(i, name, ty, flags, align, link=0, info=0, stride=0):
        nonlocal cursor
        pos = table+64*i
        size, = unpack_from("<Q", obj, pos+32)
        offset = (cursor+align-1) & -align
        expected = pack("<IIQQQQIIQQ", name, ty, flags, 0, offset, size, link, info, align, stride)
        require(obj[pos:pos+64] == expected, "section")
        require(offset + size <= table and not any(obj[cursor:offset]), "area")
        cursor = offset + size
        return obj[offset:cursor]

    first, = unpack_from("<I", obj, table+128+44)
    text = section(1, 1, 1, 6, 4)
    syms = section(2, 7, 2, 0, 8, 3, first, 24)
    pool = section(3, 15, 3, 0, 1)
    names = section(4, 23, 3, 0, 1)
    require(names == b"\0.text\0.symtab\0.strtab\0.shstrtab\0", "section names")
    require(table % 8 == 0 and table - cursor < 8 and not any(obj[cursor:table]), "padding")
    require(text and not len(text)%4 and len(syms)%24 == 0 and syms[:24] == bytes(24)
            and 1 <= first <= len(syms)//24 and pool.startswith(b"\0"), "alignment")
    functions = {}
    pos = 1
    for i in range(1, len(syms)//24):
        name, info, visibility, index, start, size = unpack_from("<IBBHQQ", syms, 24*i)
        require(name == pos and index == 1 and visibility == 0 and info == (2 if i < first else 18),
                "symbol")
        end = pool.index(0, pos)
        key = pool[pos:end].decode("ascii")
        require(key and key not in functions and size and not size%4, "function")
        functions[key] = (start, size, info == 18)
        pos = end+1
    cursor = 0
    for start, size, _ in sorted(functions.values()):
        require(start == cursor, "function range")
        cursor += size
    require(pos == len(pool) and cursor == len(text), "function coverage")
    return text, functions
