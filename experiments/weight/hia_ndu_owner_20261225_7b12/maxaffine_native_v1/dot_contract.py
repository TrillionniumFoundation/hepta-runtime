# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bounded actual-weight max-of-dot interval contract, without host score inputs."""
from fractions import Fraction
import hashlib
import json
import struct
from endpoint_codec import Q, LOWER, UPPER, encode, decode, checked_pair

DIM, MAX_VECTORS, HEADER, BELIEF_BYTES, VECTOR_BYTES = 33, 64, 384, 528, 528
INPUT_BYTES, OUTPUT_BASE = HEADER + BELIEF_BYTES, HEADER + 32
MAGIC_IN = int.from_bytes(b"HPA48IN1", "little")
MAGIC_OUT = int.from_bytes(b"HPA48OU1", "little")
TARGET = "hia_alpha33_q48_maxdot_v1"
DIGESTS = ("profile", "scientific_protocol", "source_head", "model", "dataset",
           "control", "owner_manifest", "weights", "belief")
PROFILE = dict(schema="hepta.wsp.alpha33-Q48-maxdot-profile.v1", dimensions=DIM,
    coefficients="canonical finite binary64 Q48 endpoint pairs in [-24,1]",
    belief="canonical Q48 endpoint pairs in [0,1]; exact source normalization checked by adapter",
    scaled_endpoint_max_magnitude=24*Q, scaled_endpoint_max_bits=53,
    arithmetic="integer-only binary64 decoding; exact radix-2^24 product split; directed Q48 bounds",
    vectors_per_call_max=MAX_VECTORS, beliefs_per_call=1,
    source_vectors_per_root_max=16384, roots=3, fixed_beliefs_per_root=35,
    input_bytes=INPUT_BYTES, weights_bytes_max=MAX_VECTORS*VECTOR_BYTES,
    output_bytes_max=OUTPUT_BASE+MAX_VECTORS*16, foreign_buffer_extent=65536,
    output="per-vector outward dot pairs and separate maximum lower/upper endpoints",
    complete_dot_width_strict_upper_units=924,
    cost_convention="raw V includes current and future decision costs; no further cost or scale transform",
    owner_semantics="complete read-only composite observation; no atomic multi-owner update",
    action_selection="not performed by this kernel", promotion_authority="DENY_ALL")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def sha(body):
    return hashlib.sha256(body).hexdigest()


PROFILE_SHA = sha(canonical(PROFILE))


def pin(body):
    return dict(bytes=len(body), sha256=sha(body))


def shape(tick, mask):
    return tick == 6 and mask == 49 or 0 <= tick < 6 and mask in (51,55,59)


def pack(context, binding, belief):
    keys=("vectors","root","node","action","first_vector","belief_index","tick","mask")
    if set(context)!=set(keys) or any(type(context[key]) is not int for key in keys):
        raise ValueError("exact typed context fields required")
    if set(binding)!=set(DIGESTS)-{"profile"}:
        raise ValueError("complete scientific, weight and owner identities required")
    digests={"profile":PROFILE_SHA,**binding}
    for value in digests.values():
        if type(value) is not str or len(value)!=64 or set(value)-set("0123456789abcdef") or value=="0"*64:
            raise ValueError("canonical nonzero digest required")
    if len(belief)!=DIM or any(len(pair)!=2 for pair in belief):
        raise ValueError("complete 33-component belief endpoints required")
    words=[MAGIC_IN,1,context["vectors"],DIM,48,context["root"],context["node"],
           context["action"],context["first_vector"],context["belief_index"],context["tick"],context["mask"]]
    header=struct.pack("<12Q",*words)+b"".join(bytes.fromhex(digests[name]) for name in DIGESTS)
    body=struct.pack("<66Q",*(encode(value) for pair in belief for value in pair))
    return header+body


def unpack_inputs(descriptor, weights, extent):
    if len(descriptor)!=INPUT_BYTES:
        return 10,None
    head=struct.unpack_from("<12Q",descriptor)
    if (head[0],head[1],head[3],head[4])!=(MAGIC_IN,1,DIM,48) or descriptor[96:128].hex()!=PROFILE_SHA:
        return 11,None
    count,root,node,action,start,belief_index,tick,mask=(head[i] for i in (2,5,6,7,8,9,10,11))
    if not (1<=count<=MAX_VECTORS and root<3 and node<4096 and action<6
            and start<=16384-count and belief_index<35 and shape(tick,mask) and mask&(1<<action)):
        return 12,None
    if len(weights)!=count*VECTOR_BYTES or extent!=OUTPUT_BASE+count*16:
        return 13,None
    if any(descriptor[offset:offset+32]==bytes(32) for offset in range(128,HEADER,32)):
        return 14,None
    try:
        belief_words=struct.unpack_from("<66Q",descriptor,HEADER)
        belief=[checked_pair(*belief_words[index:index+2],belief=True) for index in range(0,66,2)]
    except ValueError:
        return 15,None
    if not sum(pair[0] for pair in belief)<=Q<=sum(pair[1] for pair in belief):
        return 16,None
    try:
        weight_words=struct.unpack("<%dQ"%(len(weights)//8),weights)
        coefficients=[checked_pair(*weight_words[index:index+2]) for index in range(0,len(weight_words),2)]
    except ValueError:
        return 17,None
    return 0,dict(count=count,belief=belief,coefficients=coefficients,context=head)


def floor(value):
    return value.numerator//value.denominator


def ceil(value):
    return -((-value.numerator)//value.denominator)


def reference(descriptor, weights, extent):
    status,decoded=unpack_inputs(descriptor,weights,extent)
    if status:
        return status,b"\xa5"*extent
    rows=[]
    for vector in range(decoded["count"]):
        lower=upper=0
        for coordinate,belief in enumerate(decoded["belief"]):
            coefficient=decoded["coefficients"][vector*DIM+coordinate]
            products=[Fraction(weight*mass,Q) for weight in coefficient for mass in belief]
            lower+=floor(min(products));upper+=ceil(max(products))
        rows.append((lower,upper))
    lower_index=max(range(len(rows)),key=lambda index:rows[index][0])
    upper_index=max(range(len(rows)),key=lambda index:rows[index][1])
    body=bytearray(descriptor[:HEADER])
    struct.pack_into("<Q",body,0,MAGIC_OUT)
    body.extend(struct.pack("<qqQQ",rows[lower_index][0],rows[upper_index][1],lower_index,upper_index))
    body.extend(b"".join(struct.pack("<qq",*row) for row in rows))
    return 0,bytes(body)


def decode_output(raw):
    if len(raw)<OUTPUT_BASE:
        raise ValueError("truncated native result")
    header=struct.unpack_from("<12Q",raw)
    count=header[2]
    if header[0]!=MAGIC_OUT or not 1<=count<=MAX_VECTORS or len(raw)!=OUTPUT_BASE+16*count:
        raise ValueError("invalid native result shape")
    maximum=struct.unpack_from("<qqQQ",raw,HEADER)
    rows=[struct.unpack_from("<qq",raw,OUTPUT_BASE+16*index) for index in range(count)]
    return dict(maximum=maximum[:2],lower_argmax=maximum[2],upper_argmax=maximum[3],rows=rows)
