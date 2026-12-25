# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exact bounded rational action fallback; hashes bind evidence, never compare values."""
from fractions import Fraction
import hashlib
import json
import struct

LIMBS, LIMB_BITS, LIMB_BYTES = 16, 32, 8
LIMB_MAX = (1 << LIMB_BITS)-1
MAX_INTEGER = (1 << (LIMBS*LIMB_BITS))-1
MAX_ROWS, HEADER, RATIONAL, ROW, OUT_ROW, SCRATCH = 512, 384, 264, 1648, 80, 512
MAGIC_IN = int.from_bytes(b"HRA512I1","little")
MAGIC_OUT = int.from_bytes(b"HRA512O1","little")
SOURCE_PROFILE_SHA = "7af38f50f691f1eb079e03b1341b3eee21e973746d451e6ac356c05936c7c568"
DIGESTS = ("profile","source_profile","source_observation","objective","owner","learned_law","dataset","model","evaluator")
PROFILE = dict(schema="hepta.risk53.exact-rational-fallback.v1",version=1,
    integer_magnitude_bits=512,limb_bits=32,limbs=16,
    limb_storage="zero-extended u32 in little-endian u64 cell",
    rational="signed numerator magnitude over strictly positive denominator; unreduced fractions allowed",
    zero="negative zero refused; STOP numerator must be zero",
    actions=["STOP","WAIT","READ","REPAIR","SUBMIT_0","SUBMIT_1"],
    ordering="strict greater; first legal index wins exact ties",
    source_interval_profile_sha256=SOURCE_PROFILE_SHA,
    source_rows_max=512,batch_rows_max=512,input_bytes_max=HEADER+MAX_ROWS*ROW,
    output_bytes_max=HEADER+MAX_ROWS*OUT_ROW+SCRATCH,
    scratch="two 32-limb cross-products in output tail, cleared before successful return",
    multiplication="u32 limbs; checked u64 product+old+carry <= 2^64-1",
    atomic_refusal="validate all rows and rational words before any output store",
    source_linkage="owner verifies complete original interval observation and exact source-score numerators/denominators",
    scope="bounded exact argmax fallback; no new DP, model forward, utility optimization or quality promotion")


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False).encode()


def pin(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())


PROFILE_SHA = hashlib.sha256(canonical(PROFILE)).hexdigest()


def digest(value):
    if type(value) is not str or len(value) != 64 or set(value)-set("0123456789abcdef") or value == "0"*64:
        raise ValueError("nonzero canonical SHA-256 binding required")
    return bytes.fromhex(value)


def ratio(value):
    if type(value) is Fraction:
        numerator,denominator = value.numerator,value.denominator
    elif type(value) in (tuple,list) and len(value) == 2 and all(type(v) is int for v in value):
        numerator,denominator = value
    else:
        raise ValueError("explicit exact Fraction or integer pair required")
    if not -MAX_INTEGER <= numerator <= MAX_INTEGER or not 1 <= denominator <= MAX_INTEGER:
        raise ValueError("bounded signed numerator and positive denominator required")
    return numerator,denominator


def limbs(value):
    return [(value >> (32*i)) & LIMB_MAX for i in range(LIMBS)]


def legal_mask(tick,mask):
    return type(tick) is int and type(mask) is int and (
        (0 <= tick < 6 and mask in (51,55,59)) or (tick == 6 and mask == 49))


def pack(binding,source_rows,rows):
    if type(source_rows) is not int or not 1 <= source_rows <= MAX_ROWS:
        raise ValueError("bounded source row count required")
    if type(rows) not in (tuple,list) or not 1 <= len(rows) <= source_rows:
        raise ValueError("bounded nonempty subset required")
    if type(binding) is not dict or set(binding) != set(DIGESTS)-{"profile","source_profile"}:
        raise ValueError("complete source, owner and scientific identity required")
    identities = dict(profile=PROFILE_SHA,source_profile=SOURCE_PROFILE_SHA,**binding)
    header = struct.pack("<12Q",MAGIC_IN,1,len(rows),ROW,32,16,6,source_rows,0,0,0,0)
    header += b"".join(digest(identities[key]) for key in DIGESTS)
    body,seen,prior = [],set(),-1
    for i,row in enumerate(rows):
        if set(row) != {"source_index","tick","mask","scores","state_fee_sha256"}:
            raise ValueError("exact source row fields required")
        index = row["source_index"]
        if type(index) is not int or not prior < index < source_rows or not legal_mask(row["tick"],row["mask"]):
            raise ValueError("ordered source index and original mask shape required")
        prior = index
        identity = digest(row["state_fee_sha256"])
        if identity in seen:
            raise ValueError("duplicate state-fee identity")
        seen.add(identity)
        if type(row["scores"]) not in (tuple,list) or len(row["scores"]) != 6:
            raise ValueError("all six rational score fields required")
        pairs = [ratio(value) for value in row["scores"]]
        if pairs[0][0] != 0:
            raise ValueError("normalized STOP must be exact zero")
        payload = struct.pack("<4Q",i+1,index,row["tick"],row["mask"])+identity
        for numerator,denominator in pairs:
            payload += struct.pack("<33Q",int(numerator < 0),*limbs(abs(numerator)),*limbs(denominator))
        assert len(payload) == ROW
        body.append(payload)
    return header+b"".join(body)


def validate(raw,extent):
    if len(raw) < HEADER:
        return 10,None
    header = struct.unpack("<48Q",raw[:HEADER])
    fixed = ((0,MAGIC_IN),(1,1),(3,ROW),(4,32),(5,16),(6,6),(8,0),(9,0),(10,0),(11,0))
    if any(header[k] != v for k,v in fixed) or raw[96:128] != bytes.fromhex(PROFILE_SHA) or raw[128:160] != bytes.fromhex(SOURCE_PROFILE_SHA):
        return 10,None
    n,source_rows = header[2],header[7]
    if not 1 <= n <= source_rows <= MAX_ROWS:
        return 11,None
    if len(raw) != HEADER+n*ROW or extent != HEADER+n*OUT_ROW+SCRATCH:
        return 12,None
    if any(raw[at:at+32] == b"\0"*32 for at in range(160,HEADER,32)):
        return 13,None
    decoded,seen,indices = [],set(),[]
    for i in range(n):
        at = HEADER+i*ROW
        sequence,index,tick,mask = struct.unpack_from("<4Q",raw,at)
        if sequence != i+1:
            return 1000+i,None
        if index >= source_rows:
            return 2000+i,None
        if not legal_mask(tick,mask):
            return 3000+i,None
        identity = raw[at+32:at+64]
        if identity == b"\0"*32:
            return 4000+i,None
        if indices and index <= indices[-1]:
            return 2000+i,None
        if identity in seen:
            return 5000+i,None
        seen.add(identity)
        indices.append(index)
        scores = []
        for action in range(6):
            words = struct.unpack_from("<33Q",raw,at+64+action*RATIONAL)
            sign,numerators,denominators = words[0],words[1:17],words[17:33]
            if sign > 1 or any(word > LIMB_MAX for word in words[1:]):
                return 6000+i,None
            num = sum(word << (32*j) for j,word in enumerate(numerators))
            den = sum(word << (32*j) for j,word in enumerate(denominators))
            if den == 0 or (sign == 1 and num == 0):
                return 6000+i,None
            if action == 0 and num != 0:
                return 7000+i,None
            scores.append(Fraction(-num if sign else num,den))
        decoded.append(dict(seq=sequence,source_index=index,tick=tick,mask=mask,
                            scores=scores,state_fee_sha256=identity.hex()))
    return 0,(header,decoded)


def reference(raw,extent):
    code,parsed = validate(raw,extent)
    if code:
        return code,b"\xa5"*extent
    header,rows = parsed
    words = list(header)
    words[0],words[3] = MAGIC_OUT,OUT_ROW
    result = struct.pack("<48Q",*words)
    for row in rows:
        best,comparisons = 0,0
        for action in range(1,6):
            if row["mask"] & (1 << action):
                comparisons += 1
                if row["scores"][action] > row["scores"][best]:
                    best = action
        result += struct.pack("<6Q",row["seq"],row["source_index"],row["tick"],row["mask"],best,comparisons)
        result += bytes.fromhex(row["state_fee_sha256"])
    return 0,result+b"\0"*SCRATCH


def decode(raw):
    header = struct.unpack("<48Q",raw[:HEADER])
    assert header[0] == MAGIC_OUT and header[3] == OUT_ROW and 1 <= header[2] <= MAX_ROWS
    assert len(raw) == HEADER+header[2]*OUT_ROW+SCRATCH and raw[-SCRATCH:] == b"\0"*SCRATCH
    rows = []
    for i in range(header[2]):
        at = HEADER+i*OUT_ROW
        seq,index,tick,mask,chosen,comparisons = struct.unpack_from("<6Q",raw,at)
        rows.append(dict(seq=seq,source_index=index,tick=tick,mask=mask,chosen=chosen,
            comparisons=comparisons,state_fee_sha256=raw[at+48:at+80].hex()))
    return dict(rows=rows,source_rows=header[7],
                bindings={name:raw[96+32*j:128+32*j].hex() for j,name in enumerate(DIGESTS)})
