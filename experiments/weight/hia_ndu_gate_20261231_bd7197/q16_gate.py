# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Conservative u64 Q16 gate specification and independent host oracle."""

from fractions import Fraction
from hashlib import sha256
import importlib.util
import math
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
TARGET = "ndu128_q16_compare"
D = 83886080
THRESHOLD = 1281
LOW = 0x3FD0000000000000
HIGH = 0x4002000000000000
SIGN = 1 << 63
MANTISSA = (1 << 52) - 1


def q16_word(word):
    magnitude = word & (SIGN - 1)
    if word & SIGN == 0 or not LOW <= magnitude <= HIGH:
        raise ValueError("terminal value must be finite and in [-2.25,-.25]")
    shift = 1059 - (magnitude >> 52)
    return (((magnitude & MANTISSA) | (1 << 52)) + (1 << (shift - 1))) >> shift


def reference(raw):
    if type(raw) is not bytes or len(raw) != 2048:
        return {"status": 3, "packed": 3}
    try:
        q = [q16_word(word) for word in struct.unpack("<256Q", raw)]
    except ValueError:
        return {"status": 3, "packed": 3}
    records = []
    for offset in (0, 128):
        values = q[offset:offset + 128]
        s = sum(values)
        t = sum(value * value for value in values)
        a = (128 * 65536) ** 2 + 128 * t - s * s
        assert 0 <= a <= 1 << 47
        root = math.isqrt(a)
        c = 10 * s + root
        assert c < 1 << 28
        records.append({"S": s, "T": t, "A": a, "isqrt_A": root, "C": c})
    before, after = records
    difference = before["C"] - after["C"]
    status = 1 if difference > THRESHOLD else 2 if difference < -THRESHOLD else 0
    packed = status | before["C"] << 2 | after["C"] << 30
    return {"status": status, "packed": packed, "baseline": before, "candidate": after,
            "C_difference": difference,
            "delta_F_interval": [str(Fraction(difference - THRESHOLD, D)),
                                 str(Fraction(difference + THRESHOLD, D))]}


def generate():
    source = ROOT.parent / "hia_bounded_selector_20261222_a467/selector_codegen.py"
    expected = "61306876d3827a3297e5dd06a3c8cdd92089c20a1a87427abcdf547571b0d680"
    if sha256(source.read_bytes()).hexdigest() != expected:
        raise RuntimeError("reused SSA builder source changed")
    spec = importlib.util.spec_from_file_location("frozen_wsp_selector_codegen", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    e = module.Emit()
    e.lines[0] = "hia-asm.v1 hepta.hia.program.v9 " + TARGET
    e.declare("error_3", [])
    e.declare("entry", [("src", "readbuf")])
    e.start("entry")
    e.lines.insert(1, f"fn {TARGET}({e.env['src'][0]}:readbuf) -> (u64) effects(read,trap) entry(entry)")
    length = e.op("usize", "buffer.len", e.env["src"])
    e.guard(e.cmp("eq", length, e.c(2048, "usize")), 3)
    loop = [("src", "readbuf"), ("i", "usize")] + [(n, "u64") for n in ("s0", "t0", "s1", "t1")]
    e.set("i", e.c(0, "usize"))
    for name in ("s0", "t0", "s1", "t1"):
        e.set(name, e.c(0))
    for label in ("scan", "load"):
        e.declare(label, loop)
    e.declare("moments", [(n, "u64") for n in ("s0", "t0", "s1", "t1")])
    e.jump("scan")
    e.start("scan")
    e.branch(e.cmp("lt", e.env["i"], e.c(256, "usize")), "load", "moments")
    e.start("load")
    word = e.load(e.mul(e.env["i"], e.c(8, "usize")))
    magnitude = e.set("magnitude", e.op("u64", "bit.and", word, e.c(SIGN - 1)))
    negative = e.cmp("ne", e.op("u64", "bit.and", word, e.c(SIGN)), e.c(0))
    e.guard(e.both(negative, e.cmp("ge", magnitude, e.c(LOW)), e.cmp("le", magnitude, e.c(HIGH))), 3)
    magnitude = e.env["magnitude"]
    exponent = e.op("u64", "int.shr.checked", magnitude, e.c(52))
    shift = e.op("u64", "int.sub.checked", e.c(1059), exponent)
    mantissa = e.op("u64", "bit.or", e.op("u64", "bit.and", magnitude, e.c(MANTISSA)), e.c(1 << 52))
    half = e.op("u64", "int.shl.checked", e.c(1), e.op("u64", "int.sub.checked", shift, e.c(1)))
    q = e.op("u64", "int.shr.checked", e.add(mantissa, half), shift)
    q2, zero = e.mul(q, q), e.c(0)
    first = e.cmp("lt", e.env["i"], e.c(128, "usize"))
    for name, contribution, yes in (("s0", q, True), ("t0", q2, True), ("s1", q, False), ("t1", q2, False)):
        amount = e.op("u64", "select", first, contribution if yes else zero, zero if yes else contribution)
        e.set(name, e.add(e.env[name], amount))
    e.set("i", e.add(e.env["i"], e.c(1, "usize")))
    e.jump("scan")
    e.start("moments")
    for suffix in ("0", "1"):
        s, t = e.env["s" + suffix], e.env["t" + suffix]
        variance = e.op("u64", "int.sub.checked", e.mul(e.c(128), t), e.mul(s, s))
        e.set("a" + suffix, e.add(e.c(1 << 46), variance))
        e.set("c" + suffix, e.mul(e.c(10), s))
        e.set("lo" + suffix, e.c(0))
        e.set("hi" + suffix, e.c(1 << 24))
    e.set("iteration", e.c(0))
    roots = [(n, "u64") for n in ("a0", "a1", "c0", "c1", "lo0", "hi0", "lo1", "hi1", "iteration")]
    e.declare("roots", roots)
    e.declare("bisect", roots)
    e.declare("root_done", [(n, "u64") for n in ("c0", "c1", "lo0", "lo1")])
    e.jump("roots")
    e.start("roots")
    e.branch(e.cmp("lt", e.env["iteration"], e.c(24)), "bisect", "root_done")
    e.start("bisect")
    for suffix in ("0", "1"):
        lo, hi = e.env["lo" + suffix], e.env["hi" + suffix]
        mid = e.op("u64", "int.shr.checked", e.add(lo, hi), e.c(1))
        fits = e.cmp("le", e.mul(mid, mid), e.env["a" + suffix])
        e.set("lo" + suffix, e.op("u64", "select", fits, mid, lo))
        e.set("hi" + suffix, e.op("u64", "select", fits, hi, mid))
    e.set("iteration", e.add(e.env["iteration"], e.c(1)))
    e.jump("roots")
    e.start("root_done")
    e.set("c0", e.add(e.env["c0"], e.env["lo0"]))
    e.set("c1", e.add(e.env["c1"], e.env["lo1"]))
    for label in ("positive", "nonpositive"):
        e.declare(label, [("c0", "u64"), ("c1", "u64")])
    e.declare("pack", [("c0", "u64"), ("c1", "u64"), ("status", "u64")])
    e.branch(e.cmp("gt", e.env["c0"], e.env["c1"]), "positive", "nonpositive")
    for label, left, right, status in (("positive", "c0", "c1", 1), ("nonpositive", "c1", "c0", 2)):
        e.start(label)
        difference = e.op("u64", "int.sub.checked", e.env[left], e.env[right])
        e.set("status", e.op("u64", "select", e.cmp("gt", difference, e.c(THRESHOLD)), e.c(status), e.c(0)))
        e.jump("pack")
    e.start("pack")
    first = e.op("u64", "int.shl.checked", e.env["c0"], e.c(2))
    second = e.op("u64", "int.shl.checked", e.env["c1"], e.c(30))
    packed = e.op("u64", "bit.or", e.op("u64", "bit.or", first, second), e.env["status"])
    e.lines.append("  ret(" + packed[0] + ")")
    e.start("error_3")
    invalid = e.c(3)
    e.lines.extend(("  ret(" + invalid[0] + ")", "end", ""))
    return "\n".join(e.lines)


if __name__ == "__main__":
    output = ROOT / "ndu128_q16.hepta"
    with output.open("x") as stream:
        stream.write(generate())
    print(output)
