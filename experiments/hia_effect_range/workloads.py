# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Deterministic kernel inputs; nothing is read from a real device."""
from struct import pack
from cases import samples


def extra(key):
    yield from samples(key)
    if key=="multi":
        for flag in (0,1):
            for n in (2,3,4,5,6,10,15,17,23,24,32,46,47,48,49,61,62,63,64,65,66,127,257):
                data = b"HMRFQ001"+pack("<QQ",flag,n)+bytes((i*11)&255 for i in range(n))
                yield f"copy_{flag}_{n}",data,n+59,8
    else:
        for n in range(1,67):
            yield f"ascii_{n}",b"v"*n,n+79,8
        # Every byte in every lane, covering carry interaction and arbitrary high bytes.
        for i in range(256):
            data = bytes((i+lane*31)&255 for lane in range(8))
            yield f"lanes_{i}",data,128,8


def boundaries():
    # The old 65536-byte refusal is checked immediately after each scalar byte.
    for tag,data,cap in (("last",b"u"*65457,65536),("one_extra",b"u"*65458,65537),
                         ("escaped",b"\0"*10910,65536),("before_room",b"v"*65410+b"\0"*9,5),
                         ("after_room",b"v"*65409+b"\0"*8,65536)):
        yield tag,data,cap,8
