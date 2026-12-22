# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Numeric Q32 path kernel; source authentication stays with the NDU owner."""
from fractions import Fraction
import struct

MAGIC=int.from_bytes(b'NDUREC01','little')
OUT_MAGIC=int.from_bytes(b'NDURSO01','little')
TARGET='wsp_recursive_value_q32_v1'
SCALE=1<<32
MAX_EVENTS=512
MASK=(1<<64)-1


def signed(word):
    return word-(1<<64) if word>>63 else word


def pack(lower,upper,terminal,events):
    header=[MAGIC,1,len(events),lower&MASK,upper&MASK,terminal&MASK,0,0]
    body=[word for i,(instant,discount) in enumerate(events) for word in (i+1,instant&MASK,discount&MASK)]
    return struct.pack('<'+str(len(header)+len(body))+'Q',*(header+body))


def reference(wire,outlen):
    unchanged=b'\xa5'*outlen
    if len(wire)<64:return 1,unchanged
    magic,version,n,lo,hi,terminal,r0,r1=struct.unpack_from('<8Q',wire)
    if (magic,version,r0,r1)!=(MAGIC,1,0,0):return 2,unchanged
    if not 1<=n<=MAX_EVENTS:return 3,unchanged
    if len(wire)!=64+24*n or outlen!=64+8*(n+1):return 1,unchanged
    lo,hi,terminal=map(signed,(lo,hi,terminal))
    if lo>=hi or not lo<=terminal<=hi:return 4,unchanged
    events=[]
    for i in range(n):
        sequence,instant,discount=struct.unpack_from('<3Q',wire,64+24*i)
        if sequence!=i+1:return 6,unchanged
        instant=signed(instant)
        if not lo<=instant<=hi:return 4,unchanged
        if not discount<=SCALE:return 5,unchanged
        events.append((instant,discount))
    values=[0]*n+[terminal];projections=0
    for i,(instant,discount) in reversed(list(enumerate(events))):
        raw=instant+round(Fraction(discount*values[i+1],SCALE))
        values[i]=max(lo,min(hi,raw))
        projections+=raw!=values[i]
    words=[OUT_MAGIC,1,n,projections,0,0,0,0]+[v&MASK for v in values]
    return 0,struct.pack('<'+str(len(words))+'Q',*words)
