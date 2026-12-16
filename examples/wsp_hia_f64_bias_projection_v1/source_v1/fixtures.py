# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""63 fixed synthetic cases, no checkpoint, graph, model, random source or optimizer."""
from dataclasses import dataclass
import contract as c

@dataclass(frozen=True)
class Case:
    name: str
    base: bytes
    request: bytes
    output_length: int
    expected_status: int
    near_words: tuple = ()

def from_rank(rank):
    return rank ^ (c.SIGN if rank & c.SIGN else c.MAX_U64)

def base_words(old):
    row = [0] * 196
    for index, value in zip(c.BIAS_INDICES, old, strict=True):
        row[index] = value
    return c.pack(row)

def mutate(raw, offset, value):
    out = bytearray(raw)
    out[offset:offset+8] = c.pack([value])
    return bytes(out)

def cases():
    pos1, neg1 = 0x3ff0000000000000, 0xbff0000000000000
    pos2, neg2 = 0x4000000000000000, 0xc000000000000000
    largest, smallest = 0x7fefffffffffffff, 0xffefffffffffffff
    old = (pos1, neg1, c.SIGN)
    full = ((smallest, largest),) * 3
    base, req = base_words(old), c.request(old, full)
    result = []
    def good(name, previous, bounds, near=()):
        result.append(Case(name, base_words(previous), c.request(previous, bounds),
                           c.RESULT_BYTES, c.RESULT_BYTES, near))
    good("full_box_noop_preserves_negative_zero", old, full)
    good("three_singletons", old, ((pos2,pos2),(neg2,neg2),(0,0)))
    good("clamp_opposite_ends", (0,0,0), ((pos1,pos2),(neg2,neg1),(c.SIGN|1,1)))
    good("both_signed_zeros_distinct", (0,c.SIGN,0), ((c.SIGN,c.SIGN),(0,0),(c.SIGN,0)))
    good("finite_extremes_and_subnormal", (largest,smallest,0x0010000000000000),
         ((smallest,smallest),(largest,largest),(c.SIGN|1,1)))
    good("exact_existing_boundary", (neg1,pos1,c.SIGN), ((neg1,0),(0,pos1),(c.SIGN,0)))
    # The interval comprises exactly five adjacent finite ranks. Fractions independently verify all five.
    centers = (0x0010000000000004, 0x400fffffffffffff, 0x7fefffffffffffff,
               0x7fffffffffffffff, 0x8010000000000000, 0xbff0000000000000,
               0xffeffffffffffffb)
    for k, center in enumerate(centers):
        lo, hi = from_rank(center-2), from_rank(center+2)
        near = tuple(from_rank(r) for r in range(center-2, center+3))
        for offset in (-4,0,4):
            previous = (from_rank(center+offset),) * 3
            good("five_word_interval_%d_parent_%+d" % (k,offset), previous, ((lo,hi),)*3, near)
    def bad(name, b=base, q=req, size=c.RESULT_BYTES, status=c.INVALID_LAYOUT):
        result.append(Case(name,b,q,size,status))
    bad("short_base", b=base[:-1], status=c.INVALID_EXTENT)
    bad("long_base", b=base+b"\0"*8, status=c.INVALID_EXTENT)
    bad("short_request", q=req[:-1], status=c.INVALID_EXTENT)
    bad("long_request", q=req+b"\0"*8, status=c.INVALID_EXTENT)
    bad("short_output", size=143, status=c.INVALID_EXTENT)
    bad("long_output", size=145, status=c.INVALID_EXTENT)
    for k, word in enumerate(c.words(req)[:12]):
        bad("header_word_%d" % k, q=mutate(req,k*8,word^1))
    for j in range(3):
        bad("action_mapping_%d" % j, q=mutate(req,96+40*j,4))
        bad("physical_index_%d" % j, q=mutate(req,104+40*j,195))
        bad("stale_bias_%d" % j, q=mutate(req,112+40*j,old[j]^1), status=c.STALE_WORD)
    bad("lower_nan", q=mutate(req,120,0x7ff8000000000001), status=c.NONFINITE_WORD)
    bad("upper_positive_infinity", q=mutate(req,128,0x7ff0000000000000), status=c.NONFINITE_WORD)
    bad("lower_negative_infinity", q=mutate(req,160,0xfff0000000000000), status=c.NONFINITE_WORD)
    for j in range(3):
        q=mutate(mutate(req,120+40*j,pos1),128+40*j,neg1)
        bad("reversed_interval_%d" % j,q=q,status=c.REVERSED_BOUNDS)
    bad("untouched_head_nan", b=mutate(base,0,0x7ff8000000000001),status=c.NONFINITE_WORD)
    bad("belief_head_infinity", b=mutate(base,195*8,0x7ff0000000000000),status=c.NONFINITE_WORD)
    bad("signed_zero_reversed", q=mutate(mutate(req,120,0),128,c.SIGN),status=c.REVERSED_BOUNDS)
    assert len(result)==63 and sum(x.expected_status==144 for x in result)==27
    return tuple(result)
