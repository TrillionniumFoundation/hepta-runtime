# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Four-node signed-integer Q32 ABI; no F64/model/edit/quality authority."""
from fractions import Fraction
import hashlib
import struct
MAX_U64=(1<<64)-1
SIGN=1<<63
Q=1<<32
CAP=1<<40
NEG_CAP=(1<<64)-CAP
GRAPH_BYTES=352
BOX_BYTES=128
RESULT_BYTES=512
FOREIGN_MAX_EXTENT=2048
GRAPH_MAGIC=int.from_bytes(b"HQ4GRP1\0","little")
BOX_MAGIC=int.from_bytes(b"HQ4BOX1\0","little")
RESULT_MAGIC=int.from_bytes(b"HQ4RES1\0","little")
INVALID_EXTENT=0xffffffe1
INVALID_HEADER=0xffffffe2
INVALID_DOMAIN=0xffffffe3
INVALID_PADDING=0xffffffe4
FEASIBLE=1
INFEASIBLE=2
MINIMUM=3
COMPILER_COMMIT="4eb5d1242f49745f5bceb2134e2db5f189952478"
ENTRY="wspdcq32_f15"
NATIVE_CALLS=104
HIA_CONSTANTS={name:value for name,value in tuple(globals().items())
    if name in ("MAX_U64","SIGN","CAP","NEG_CAP","GRAPH_BYTES","BOX_BYTES",
                "RESULT_BYTES","GRAPH_MAGIC","BOX_MAGIC","RESULT_MAGIC",
                "INVALID_EXTENT","INVALID_HEADER","INVALID_DOMAIN","INVALID_PADDING")}

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def signed(value):
    if type(value) is not int or not 0<=value<=MAX_U64:
        raise ValueError("exact u64 word required")
    return value-(1<<64) if value&SIGN else value

def word(value):
    if type(value) is not int or not -(1<<63)<=value<(1<<63):
        raise ValueError("exact signed i64 coefficient required")
    return value&MAX_U64

def pack(values):
    values=tuple(values)
    if any(type(v) is not int or not 0<=v<=MAX_U64 for v in values):
        raise ValueError("u64 words only: no bool/float/truncation")
    return b"".join(v.to_bytes(8,"little") for v in values)

def words(raw):
    if type(raw) is not bytes or len(raw)%8:
        raise ValueError("immutable whole-word packet required")
    return struct.unpack("<"+"Q"*(len(raw)//8),raw)

def rational(value):
    if type(value) is int:
        return Fraction(value)
    if type(value) is Fraction:
        return value
    if type(value) is str:
        if len(value)>4096:
            raise ValueError("rational text budget")
        return Fraction(value)
    raise ValueError("exact rational int/Fraction/string required; no float")

def floor_q32(value):
    x=rational(value)*Q
    return x.numerator//x.denominator

def ceil_q32(value):
    x=rational(value)*Q
    return -((-x.numerator)//x.denominator)

def grid_bound(value,lower):
    if type(lower) is not bool:
        raise ValueError("lower must be bool")
    result=ceil_q32(value) if lower else floor_q32(value)
    if not -CAP<=result<=CAP:
        raise ValueError("unsupported Q32 coefficient magnitude")
    return result

def make_graph(edges,source_manifest_sha256):
    """(u,v,cost_integer,positive_source_id); parallel edges already aggregated."""
    if type(source_manifest_sha256) is not str or len(source_manifest_sha256)!=64:
        raise ValueError("source manifest SHA256 required")
    digest=bytes.fromhex(source_manifest_sha256)
    if digest==bytes(32):
        raise ValueError("nonzero source manifest required")
    slots=[(0,0)]*16
    mask=0
    for u,v,cost,source in edges:
        if any(type(x) is not int for x in (u,v,cost,source)):
            raise ValueError("integer edge fields")
        if not 0<=u<4 or not 0<=v<4 or not -CAP<=cost<=CAP or not 1<=source<=MAX_U64:
            raise ValueError("edge outside declared domain")
        k=4*u+v
        if mask&(1<<k):
            raise ValueError("parallel edge must be canonically aggregated")
        mask|=1<<k
        slots[k]=(word(cost),source)
    return pack((GRAPH_MAGIC,1,4,mask,32,CAP,1,0))+digest+pack(
        value for slot in slots for value in slot)

def make_box(lower,upper,maximum,mode=2):
    lo,hi=tuple(lower),tuple(upper)
    if len(lo)!=3 or len(hi)!=3:
        raise ValueError("three finite closed intervals")
    if any(type(x) is not int or not -CAP<=x<=CAP for x in (*lo,*hi)):
        raise ValueError("signed integer bound domain")
    if type(maximum) is not int or not 0<=maximum<=CAP or type(mode) is not int or mode not in (1,2):
        raise ValueError("radius/mode domain")
    # Reversed intervals are mathematical infeasibility, never repaired.
    return pack((BOX_MAGIC,1,mode,3,maximum,32,7,0,
        *(word(v) for pair in zip(lo,hi,strict=True) for v in pair),0,0))

def compile_actions(rows,nodes,source_manifest_sha256,margin=0,tie="weak"):
    """Ideal affine constraints; not RN-F64 argmax equivalence.
    rows=(scores,target,legal_mask); fixed actions may share reference node 0.
    stable_first imposes strict dominance over earlier legal actions on the grid.
    """
    nodes=tuple(nodes)
    if not nodes or len(nodes)>64 or any(type(v) is not int or not 0<=v<4 for v in nodes):
        raise ValueError("declared action-node mapping")
    m=rational(margin)
    if m<0 or tie not in ("weak","stable_first"):
        raise ValueError("nonnegative margin and declared tie mode required")
    aggregate={}
    provenance=[]
    for row_id,(scores,target,mask) in enumerate(rows):
        if row_id>=100000:
            raise ValueError("source row budget")
        scores=tuple(map(rational,scores));mask=tuple(mask)
        if (len(scores)!=len(nodes) or len(mask)!=len(nodes)
            or any(type(x) is not bool for x in mask)
            or type(target) is not int or not 0<=target<len(nodes) or not mask[target]):
            raise ValueError("visible legal target/mask/score dimensions")
        for other in range(len(nodes)):
            if other==target or not mask[other]:
                continue
            gap=scores[target]-scores[other]
            cap=floor_q32(gap-m)
            strict=tie=="stable_first" and other<target
            if strict:
                cap=min(cap,ceil_q32(gap)-1)
            if not -CAP<=cap<=CAP:
                raise ValueError("compiled constraint outside native domain; no clipping")
            source_id=1+row_id*len(nodes)+other
            key=(nodes[target],nodes[other])
            rec={"source_id":source_id,"row":row_id,"target":target,"competitor":other,
                 "u":key[0],"v":key[1],"cost":cap,"strict_tie":strict,
                 "score_gap":str(gap),"margin":str(m)}
            provenance.append(rec)
            prior=aggregate.get(key)
            if prior is None or (cap,source_id)<(prior["cost"],prior["source_id"]):
                aggregate[key]=rec
    edges=[(r["u"],r["v"],r["cost"],r["source_id"])
           for _,r in sorted(aggregate.items())]
    return make_graph(edges,source_manifest_sha256),provenance
