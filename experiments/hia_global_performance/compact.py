# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Lossless, text-only archive of the original harness observations including warm-up."""
import base64
import zlib

from corpus import ACTIVE,FIXED,ROUNDS,size,variants,need

CYCLES = 32
BLOCKS = [(key,rate) for key in ACTIVE for rate in ((5,50,95) if key=="branch" else (0,))]


def write(buf,n):
    n = -2*n-1 if n<0 else 2*n
    while n>=128:
        buf.append(128|(n&127))
        n >>= 7
    buf.append(n)


def read(buf):
    n = 0
    for i in range(10):
        b = next(buf)
        n |= (b&127)<<(i*7)
        if b<128:
            return -(n//2)-1 if n&1 else n//2
    raise ValueError("metric overflow")


def schedule(key):
    return {(m,p,v) for m in range(2 if size(key) else 1) for p in range(2)
            for v in range(len(variants(key)))}


def encode(text):
    lines = iter(text.splitlines())
    encoded = []
    for key,rate in BLOCKS:
        hdr = next(lines)
        fields = hdr.split()
        need(len(fields)==8 and fields[:3]==["case",str(list(FIXED).index(key)),str(rate)],"block")
        buf = bytearray()
        prev = {}
        for r in range(ROUNDS+1):
            tag,stage,*parts = next(lines).split()
            need(tag=="row" and int(stage)==r,"round")
            unseen = schedule(key)
            for item in parts:
                m,p,v,c,wall,cpu = map(int,item.split(":"))
                unseen.remove((m,p,v))
                need(c==CYCLES and 0<wall<2**63 and 0<cpu<2**63,"latency")
                index = 32*m+16*p+v
                buf.append(index)
                write(buf,cpu-prev.get(index,0))
                write(buf,wall-cpu)
                prev[index] = cpu
            need(not unseen,"missing data")
        encoded.append(hdr+" "+base64.b85encode(zlib.compress(buf,9)).decode()+"\n")
    need(next(lines,None) is None,"unexpected records")
    return "".join(encoded)


def decode(packed):
    result = []
    for line,(key,rate) in zip(packed.splitlines(),BLOCKS,strict=True):
        hdr,token = line.rsplit(" ",1)
        result.append(hdr+"\n")
        buf = iter(zlib.decompress(base64.b85decode(token)))
        prev = {}
        for r in range(ROUNDS+1):
            unseen = schedule(key)
            row = ["row",str(r)]
            while unseen:
                index = next(buf)
                m,p,v = index//32,(index//16)%2,index%16
                unseen.remove((m,p,v))
                cpu = prev.get(index,0)+read(buf)
                wall = cpu+read(buf)
                prev[index] = cpu
                row.append(f"{m}:{p}:{v}:{CYCLES}:{wall}:{cpu}")
            result.append(" ".join(row)+"\n")
        need(next(buf,None) is None,"extra measurements")
    return "".join(result)
