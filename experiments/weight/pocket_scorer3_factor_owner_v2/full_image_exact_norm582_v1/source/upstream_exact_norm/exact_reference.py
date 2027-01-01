"""Future-only exact dyadic norm gate. Pure standard library; no model/runtime imports.

This module returns arithmetic evidence, never model admission. A trusted owner
must independently bind complete effective F32 images to the original parent and
a successful unchanged norm_report invocation. Historical r5 is not requalified.
"""
from __future__ import annotations
import struct
from dataclasses import dataclass

TOTAL_WORDS = 591104
PAGE_WORDS = 1024
MAX_PAGES = 578
LAYER_SHAPES = {"scorer.1": (768, 768), "scorer.3": (1, 768), "act_head.2": (2, 256)}
LAYER_WORDS = {k: a*b for k, (a,b) in LAYER_SHAPES.items()}
THRESHOLD_BITS = {1: 0x3f747ae147ae147b, 2: 0x3f647ae147ae147b}
K = 5764607523034235
Q = {1: 60, 2: 61}
PAGE_MAGIC = int.from_bytes(b"DYNPAGE1", "little")
PAGE_OUT_MAGIC = int.from_bytes(b"DYNOUT01", "little")
MERGE_MAGIC = int.from_bytes(b"DYNMRG01", "little")
MERGE_OUT_MAGIC = int.from_bytes(b"DYNFIN01", "little")
U64 = (1 << 64) - 1

class InvalidInput(ValueError):
    pass

def exact_int(value, name, lower, upper):
    if type(value) is not int or not lower <= value <= upper:
        raise InvalidInput(name)
    return value

def decode_f32_word(word):
    """Return I with value=I*2^-149. Signed zeros both map to integer zero."""
    exact_int(word, "u32 finite word", 0, (1 << 32) - 1)
    exponent = (word >> 23) & 255
    fraction = word & ((1 << 23) - 1)
    if exponent == 255:
        raise InvalidInput("NaN/Inf word")
    magnitude = fraction if exponent == 0 else ((1 << 23) | fraction) << (exponent - 1)
    return -magnitude if word >> 31 else magnitude

def decode_threshold_bits(mode):
    exact_int(mode, "mode", 1, 2)
    bits = THRESHOLD_BITS[mode]
    exponent = ((bits >> 52) & 2047) - 1023
    mantissa = (1 << 52) | (bits & ((1 << 52) - 1))
    power = exponent - 52
    numerator, denominator = (mantissa << power, 1) if power >= 0 else (mantissa, 1 << -power)
    while numerator % 2 == 0 and denominator > 1:
        numerator //= 2
        denominator //= 2
    if numerator != K or denominator != 1 << Q[mode]:
        raise InvalidInput("threshold bit contract changed")
    return numerator, Q[mode]

def aggregate_f32_words(parent, effective, *, limit=TOTAL_WORDS):
    if type(parent) is not bytes or type(effective) is not bytes:
        raise InvalidInput("immutable complete bytes required")
    exact_int(limit, "word limit", 1, TOTAL_WORDS)
    if len(parent) != len(effective) or not parent or len(parent) % 4:
        raise InvalidInput("complete equal F32 images")
    n = len(parent) // 4
    if n > limit:
        raise InvalidInput("word limit")
    s = d = 0
    for (pw,), (ew,) in zip(struct.iter_unpack("<I", parent), struct.iter_unpack("<I", effective)):
        p, e = decode_f32_word(pw), decode_f32_word(ew)
        s += (e-p)*(e-p)
        d += p*p
    if not (s < 1 << 576 and d < 1 << 574):
        raise InvalidInput("proved aggregate width violated")
    return n, s, d

def compare_aggregate(n, s, d, mode):
    """Arithmetic comparator only. (n,s,d) does not prove input provenance."""
    exact_int(n, "n", 1, TOTAL_WORDS)
    exact_int(s, "S", 0, (1 << 576) - 1)
    exact_int(d, "D positive", 1, (1 << 574) - 1)
    k, q = decode_threshold_bits(mode)
    left, right = s << (2*q), d*k*k
    if not (left < 1 << 698 and right < 1 << 680):
        raise InvalidInput("proved comparison width violated")
    return left <= right, left, right

def exact_norm_additional_gate(parent_layers, effective_layers):
    """Check full three-layer images. Does not call, replace, or bypass old gate."""
    if type(parent_layers) is not dict or type(effective_layers) is not dict:
        raise InvalidInput("explicit layer maps")
    if set(parent_layers) != set(LAYER_WORDS) or set(effective_layers) != set(LAYER_WORDS):
        raise InvalidInput("full exact layer set")
    records = {}
    total_s = total_d = total_n = 0
    for name, expected in LAYER_WORDS.items():
        p, e = parent_layers[name], effective_layers[name]
        if type(p) is not bytes or len(p) != 4*expected or type(e) is not bytes or len(e) != 4*expected:
            raise InvalidInput("full layer shape:" + name)
        n, s, d = aggregate_f32_words(p, e)
        ok, left, right = compare_aggregate(n, s, d, 1)
        records[name] = {"words": n, "S": str(s), "D": str(d),
                         "pass_exact": ok, "left": str(left), "right": str(right)}
        total_s += s; total_d += d; total_n += n
    ok, left, right = compare_aggregate(total_n, total_s, total_d, 2)
    exact_pass = ok and all(r["pass_exact"] for r in records.values())
    return {"schema": "hepta.future-exact-dyadic-norm.arithmetic.v1",
            "scope": "FUTURE_ADMISSION_ONLY", "layers": records,
            "global": {"words": total_n, "S": str(total_s), "D": str(total_d),
                       "pass_exact": ok, "left": str(left), "right": str(right)},
            "exact_gate_pass": exact_pass, "old_gate_executed_here": False,
            "model_admission": False, "historical_requalification": False,
            "requires": "trusted full-image provenance AND unchanged original norm_report pass"}

def limbs(value, length):
    exact_int(value, "unsigned limb value", 0, (1 << (64*length))-1)
    return tuple((value >> (64*i)) & U64 for i in range(length))

def unlimbs(words):
    value = 0
    for i, word in enumerate(words):
        exact_int(word, "limb", 0, U64)
        value |= word << (64*i)
    return value

def make_page_input(parent, effective):
    n, _, _ = aggregate_f32_words(parent, effective, limit=PAGE_WORDS)
    out = bytearray(struct.pack("<QQQQ", PAGE_MAGIC, n, 0, 0))
    for i in range(n):
        out.extend(parent[4*i:4*i+4]); out.extend(effective[4*i:4*i+4])
    return bytes(out)

def page_reference(source):
    if type(source) is not bytes or len(source) < 32:
        raise InvalidInput("page header")
    magic, n, r0, r1 = struct.unpack_from("<QQQQ", source)
    if magic != PAGE_MAGIC or r0 or r1 or not 1 <= n <= PAGE_WORDS or len(source) != 32+8*n:
        raise InvalidInput("page layout")
    p = b"".join(source[32+8*i:36+8*i] for i in range(n))
    e = b"".join(source[36+8*i:40+8*i] for i in range(n))
    _, s, d = aggregate_f32_words(p, e, limit=PAGE_WORDS)
    return struct.pack("<20Q", PAGE_OUT_MAGIC, n, *limbs(s, 9), *limbs(d, 9))

def read_page_record(record):
    if type(record) is not bytes or len(record) != 160:
        raise InvalidInput("page record length")
    words = struct.unpack("<20Q", record)
    if words[0] != PAGE_OUT_MAGIC or not 1 <= words[1] <= PAGE_WORDS:
        raise InvalidInput("page record header")
    return words[1], unlimbs(words[2:11]), unlimbs(words[11:20])

def make_merge_input(records, expected_n, mode):
    exact_int(expected_n, "expected_n", 1, TOTAL_WORDS)
    decode_threshold_bits(mode)
    if type(records) is not tuple or not 1 <= len(records) <= MAX_PAGES:
        raise InvalidInput("ordered page tuple")
    if sum(read_page_record(x)[0] for x in records) != expected_n:
        raise InvalidInput("page count sum")
    return struct.pack("<QQQQ", MERGE_MAGIC, expected_n, len(records), mode) + b"".join(records)

def merge_reference(source):
    if type(source) is not bytes or len(source) < 32:
        raise InvalidInput("merge header")
    magic, expected, count, mode = struct.unpack_from("<QQQQ", source)
    if magic != MERGE_MAGIC or not 1 <= count <= MAX_PAGES or len(source) != 32+count*160:
        raise InvalidInput("merge layout")
    exact_int(expected, "expected", 1, TOTAL_WORDS)
    decode_threshold_bits(mode)
    n = s = d = 0
    for i in range(count):
        ni, si, di = read_page_record(source[32+160*i:192+160*i])
        n += ni; s += si; d += di
    if n != expected:
        raise InvalidInput("merge count")
    ok, left, right = compare_aggregate(n, s, d, mode)
    words = (MERGE_OUT_MAGIC, n, mode, 1 if ok else 2,
             *limbs(s, 9), *limbs(d, 9), *limbs(left, 12), *limbs(right, 12), 0, 0)
    return struct.pack("<48Q", *words)
