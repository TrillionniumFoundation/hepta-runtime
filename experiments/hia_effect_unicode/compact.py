# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Lossless text encoding. Keep calls, randomized order and every measured nanosecond."""
import base64
import zlib
from inventory import KINDS
from inputs import require,ROUNDS,MODES


def add(data,n):
    require(0<=n<2**63,"nonnegative integer")
    while n>=128:
        data.append(128|(n&127))
        n>>=7
    data.append(n)


def read(stream):
    x = 0
    for i in range(9):
        b = next(stream)
        x |= (b&127)<<(7*i)
        if b<128:
            return x
    raise ValueError("integer width")


def encode(text):
    n = len(KINDS)
    packet = bytearray()
    source = iter(text.splitlines())
    for m in range(len(MODES)):
        calls = [0]*n
        prev = [0]*n
        batch = bytearray()
        for r in range(ROUNDS):
            mode,index,*samples = next(source).split()
            require((int(mode),int(index))==(m,r),"round")
            seen = set()
            for sample in samples:
                k,c,t = map(int,sample.split(":"))
                require(0<=k<n and k not in seen and c>0 and t>0,"observation")
                require(not r or c==calls[k],"calibration")
                seen.add(k)
                calls[k] = c
                batch.append(k)
                diff = t-prev[k]
                add(batch,2*diff if diff>=0 else -2*diff-1)
                prev[k] = t
            require(len(seen)==n,"all variants")
        for c in calls:
            add(packet,c)
        packet.extend(batch)
    require(next(source,None) is None,"excess rows")
    token = base64.b85encode(zlib.compress(packet,9)).decode("ascii")
    require(decode(token)==text,"lossless timing archive")
    return token


def decode(token):
    data = iter(zlib.decompress(base64.b85decode(token)))
    lines = []
    for mode in range(len(MODES)):
        calls = [read(data) for k in KINDS]
        prev = [0]*len(KINDS)
        for r in range(ROUNDS):
            obs = []
            for _ in KINDS:
                k = next(data)
                diff = read(data)
                prev[k] += diff//2 if not diff&1 else -(diff//2)-1
                obs.append(f"{k}:{calls[k]}:{prev[k]}")
            lines.append(f"{mode} {r} "+" ".join(obs)+"\n")
    require(next(data,None) is None,"trailing observations")
    return "".join(lines)
