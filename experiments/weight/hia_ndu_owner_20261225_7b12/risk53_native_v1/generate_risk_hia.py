# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Generate native integer HIA transforms; no model/evaluator Python fallback."""
from pathlib import Path
import struct
import sys

from hia_builder import Builder
from risk_contract import HEADER, ROW, OUT_ROW, MAX_ROWS, MAGIC_IN, MAGIC_OUT, PROFILE_SHA, Q

TARGET = "hia_risk53_interval_transform_v1"
DIVIDE = "risk53_signed_div_q32_outward"


def source_text():
    b = Builder()

    def select(test, yes, no): return b.op("select", [test, yes, no], yes.typ)
    def sub(a, c): return b.binary("int.sub.checked", a, c)
    def ci(v): return b.const(v, "i64")
    def cu(v): return b.const(v, "u64")
    def minimum(a, c): return select(b.cmp("le", a, c), a, c)
    def maximum(a, c): return select(b.cmp("ge", a, c), a, c)
    def fixed(g, at, signed=False):
        value = b.load(g, b.const(at))
        return b.cast(value, "i64") if signed else value
    def nonzero(words): return b.any(*(b.cmp("ne", word, cu(0)) for word in words))
    def quotient(n, d, upper):
        return b.op("call", [n, b.cast(d, "u64"), b.const(upper, "bool")], "i64", {"function": DIVIDE})

    # A 32-step quotient/remainder recurrence replaces an overflowing num*Q.
    c = b.fn(DIVIDE, [("num", "i64"), ("den", "u64"), ("upper", "bool")], ["trap"], "i64")
    negative = b.cmp("lt", c["num"], ci(0))
    word = b.cast(c["num"], "u64")
    magnitude = select(negative, b.binary("int.sub.wrap", cu(0), word), word)
    whole = b.binary("int.div.checked", magnitude, c["den"])
    remainder = b.binary("int.rem.checked", magnitude, c["den"])
    spec = [("den", "u64"), ("negative", "bool"), ("upper", "bool"),
            ("q", "u64"), ("rem", "u64"), ("left", "u64")]
    b.jump("divide_loop", [c["den"], negative, c["upper"], whole, remainder, cu(32)])
    c = b.block("divide_loop", spec)
    b.branch(b.cmp("gt", c["left"], cu(0)), "divide_step", list(c.values()),
             "divide_done", list(c.values()))
    c = b.block("divide_step", spec)
    twice = b.mul(c["rem"], cu(2))
    bit = b.cmp("ge", twice, c["den"])
    rem = select(bit, b.binary("int.sub.wrap", twice, c["den"]), twice)
    q = b.add(b.mul(c["q"], cu(2)), select(bit, cu(1), cu(0)))
    b.jump("divide_loop", [c["den"], c["negative"], c["upper"], q, rem, sub(c["left"], cu(1))])
    c = b.block("divide_done", spec)
    away = b.all(b.cmp("ne", c["upper"], c["negative"]), b.cmp("gt", c["rem"], cu(0)))
    q = b.add(c["q"], select(away, cu(1), cu(0)))
    result = select(c["negative"], b.binary("int.sub.wrap", cu(0), q), q)
    b.ret(b.cast(result, "i64"))
    b.end()

    spec = [("g", "readbuf"), ("out", "mutbuf")]
    c = b.fn(TARGET, spec, ["read", "write", "trap"])
    c["glen"], c["olen"] = b.op("buffer.len", [c["g"]], "usize"), b.op("buffer.len", [c["out"]], "usize")
    c = b.guard(b.cmp("ge", c["glen"], b.const(HEADER)), 10, c)
    h = [fixed(c["g"], 8*j) for j in range(40)]
    checks = [b.cmp("eq", h[j], cu(v)) for j, v in
              ((0, MAGIC_IN), (1, 1), (3, ROW), (4, 32), (8, 6), (9, 0), (38, 0), (39, 0))]
    checks += [b.cmp("eq", h[10+j], cu(v)) for j, v in enumerate(struct.unpack("<4Q", bytes.fromhex(PROFILE_SHA)))]
    c["n"], c["mode"] = b.cast(h[2], "usize"), h[5]
    c["eta_lo"], c["eta_hi"] = b.cast(h[6], "i64"), b.cast(h[7], "i64")
    c = b.guard(b.all(*checks), 10, c)
    c = b.guard(b.all(b.cmp("ge", c["n"], b.const(1)), b.cmp("le", c["n"], b.const(MAX_ROWS))), 11, c)
    c = b.guard(b.all(b.cmp("eq", c["glen"], b.add(b.const(HEADER), b.mul(c["n"], b.const(ROW)))),
                     b.cmp("eq", c["olen"], b.add(b.const(HEADER), b.mul(c["n"], b.const(OUT_ROW))))), 12, c)
    c = b.guard(b.all(b.cmp("ge", c["eta_lo"], ci(-Q)), b.cmp("le", c["eta_lo"], c["eta_hi"]),
                     b.cmp("le", c["eta_hi"], ci(3*Q))), 13, c)
    c = b.guard(b.all(*(nonzero([fixed(c["g"], start+8*j) for j in range(4)])
                        for start in range(112, 304, 32))), 14, c)
    c = b.guard(b.any(b.cmp("eq", c["mode"], cu(1)), b.cmp("eq", c["mode"], cu(2))), 15, c)
    common = spec + [("n", "usize"), ("mode", "u64"), ("eta_lo", "i64"), ("eta_hi", "i64")]
    rowspec = common + [("i", "usize")]
    b.jump("validate_loop", [c[k] for k, _ in common] + [b.const(0)])
    c = b.block("validate_loop", rowspec)
    b.branch(b.cmp("lt", c["i"], c["n"]), "validate_row", list(c.values()),
             "apply_loop", list(c.values())[:-1] + [b.const(0)])
    c = b.block("validate_row", rowspec)
    at = b.add(b.const(HEADER), b.mul(c["i"], b.const(ROW)))
    words = [b.load(c["g"], at, 8*j) for j in range(18)]
    ok = b.all(b.cmp("eq", words[0], b.add(b.cast(c["i"], "u64"), cu(1))),
               b.cmp("eq", words[3], cu(0)))
    b.branch(ok, "validate_tick", list(c.values()), "bad_row", [c["i"], b.const(1000, "u32")])
    c = b.block("validate_tick", rowspec)
    at = b.add(b.const(HEADER), b.mul(c["i"], b.const(ROW)))
    tick = b.load(c["g"], at, 8)
    b.branch(b.cmp("le", tick, cu(6)), "validate_mask", list(c.values()),
             "bad_row", [c["i"], b.const(2000, "u32")])
    c = b.block("validate_mask", rowspec)
    at = b.add(b.const(HEADER), b.mul(c["i"], b.const(ROW)))
    tick, mask = b.load(c["g"], at, 8), b.load(c["g"], at, 16)
    before = b.all(b.cmp("lt", tick, cu(6)), b.any(*(b.cmp("eq", mask, cu(v)) for v in (51, 55, 59))))
    terminal = b.all(b.cmp("eq", tick, cu(6)), b.cmp("eq", mask, cu(49)))
    b.branch(b.any(before, terminal), "validate_identity", list(c.values()),
             "bad_row", [c["i"], b.const(3000, "u32")])
    c = b.block("validate_identity", rowspec)
    at = b.add(b.const(HEADER+112), b.mul(c["i"], b.const(ROW)))
    identity = [b.load(c["g"], at, 8*j) for j in range(4)]
    b.branch(nonzero(identity), "duplicate_loop", list(c.values()) + [b.const(0)],
             "bad_row", [c["i"], b.const(4000, "u32")])
    dspec = rowspec + [("j", "usize")]
    c = b.block("duplicate_loop", dspec)
    b.branch(b.cmp("lt", c["j"], c["i"]), "duplicate_check", list(c.values()),
             "validate_fee", [c[k] for k, _ in rowspec])
    c = b.block("duplicate_check", dspec)
    current = b.add(b.const(HEADER+112), b.mul(c["i"], b.const(ROW)))
    previous = b.add(b.const(HEADER+112), b.mul(c["j"], b.const(ROW)))
    different = b.any(*(b.cmp("ne", b.load(c["g"], current, 8*j), b.load(c["g"], previous, 8*j)) for j in range(4)))
    b.branch(different, "duplicate_loop", [c[k] for k, _ in rowspec] + [b.add(c["j"], b.const(1))],
             "bad_row", [c["i"], b.const(5000, "u32")])
    for label, offset, next_label, low, high, code in (
            ("validate_fee", 32, "validate_posterior", 0, 2*Q, 6000),
            ("validate_posterior", 48, "validate_continuation", 0, Q, 7000)):
        c = b.block(label, rowspec)
        at = b.add(b.const(HEADER+offset), b.mul(c["i"], b.const(ROW)))
        lo, hi = (b.cast(b.load(c["g"], at, 8*j), "i64") for j in range(2))
        ok = b.all(b.cmp("ge", lo, ci(low)), b.cmp("le", lo, hi), b.cmp("le", hi, ci(high)))
        b.branch(ok, next_label, list(c.values()), "bad_row", [c["i"], b.const(code, "u32")])
    c = b.block("validate_continuation", rowspec)
    at = b.add(b.const(HEADER+64), b.mul(c["i"], b.const(ROW)))
    vs = [b.cast(b.load(c["g"], at, 8*j), "i64") for j in range(6)]
    ordered = b.all(*(b.cmp("le", vs[j], vs[j+1]) for j in (0, 2, 4)))
    bounded = b.all(*(b.all(b.cmp("ge", vs[j], ci(-24*Q)), b.cmp("le", vs[j+1], ci(Q))) for j in (0, 2, 4)))
    ok = b.all(ordered, b.any(b.cmp("eq", c["mode"], cu(2)), bounded))
    b.branch(ok, "validate_loop", [c[k] for k, _ in common] + [b.add(c["i"], b.const(1))],
             "bad_row", [c["i"], b.const(8000, "u32")])

    c = b.block("apply_loop", rowspec)
    b.branch(b.cmp("lt", c["i"], c["n"]), "apply_features", list(c.values()),
             "finish", [c[k] for k, _ in common])
    c = b.block("apply_features", rowspec)
    at = b.add(b.const(HEADER), b.mul(c["i"], b.const(ROW)))
    out_at = b.add(b.const(HEADER), b.mul(c["i"], b.const(OUT_ROW)))
    tick = b.load(c["g"], at, 8)
    f0, f1, p0, p1 = (b.cast(b.load(c["g"], at, 32+8*j), "i64") for j in range(4))
    x0, x1 = sub(f0, c["eta_hi"]), sub(f1, c["eta_lo"])

    def scale_numerator(x):
        clipped = minimum(ci(2*Q), maximum(ci(0), b.add(x, ci(Q))))
        return b.add(ci(2*Q), b.mul(ci(5), clipped))

    def rho_numerator(x):
        magnitude = select(b.cmp("lt", x, ci(0)), sub(ci(0), x), x)
        return b.mul(ci(5), maximum(ci(0), sub(ci(Q), magnitude)))

    an0, an1 = scale_numerator(x0), scale_numerator(x1)
    rn0, rn1 = rho_numerator(x0), rho_numerator(x1)
    A0 = b.binary("int.div.checked", an0, ci(2))
    A1 = b.binary("int.div.checked", b.add(an1, ci(1)), ci(2))
    crosses = b.all(b.cmp("le", x0, ci(0)), b.cmp("ge", x1, ci(0)))
    rho0 = b.binary("int.div.checked", minimum(rn0, rn1), ci(2))
    rho1 = b.binary("int.div.checked", b.add(select(crosses, ci(5*Q), maximum(rn0, rn1)), ci(1)), ci(2))
    k0 = minimum(quotient(rn0, an0, False), quotient(rn1, an1, False))
    k1 = select(crosses, ci((5*Q+6)//7), maximum(quotient(rn0, an0, True), quotient(rn1, an1, True)))
    U0lo = sub(sub(ci(0), f1), b.mul(ci(5), maximum(ci(0), x1)))
    U0hi = sub(sub(ci(0), f0), b.mul(ci(5), maximum(ci(0), x0)))
    d0, d1 = sub(b.mul(ci(2), p0), ci(Q)), sub(b.mul(ci(2), p1), ci(Q))
    values = [A0, A1, rho0, rho1, k0, k1, U0lo, U0hi,
              sub(U0lo, ci((Q+99)//100)), sub(U0hi, ci(Q//100)), d0, d1,
              sub(sub(ci(0), d1), k1), sub(sub(ci(0), d0), k0), sub(d0, k1), sub(d1, k0)]
    for j, value in enumerate(values):
        b.op("buffer.store.u64.le", [c["out"], b.add(out_at, b.const(32+8*j)), b.cast(value, "u64")])
    time_numerator = b.mul(sub(cu(6), tick), cu(Q))
    remaining = [b.binary("int.div.checked", time_numerator, cu(6)),
                 b.binary("int.div.checked", b.add(time_numerator, cu(5)), cu(6))]
    for j, value in enumerate(remaining):
        b.op("buffer.store.u64.le", [c["out"], b.add(out_at, b.const(208+8*j)), value])
    for j in range(4):
        b.op("buffer.store.u64.le", [c["out"], b.add(out_at, b.const(224+8*j)), b.load(c["g"], at, 112+8*j)])
    b.branch(b.cmp("eq", c["mode"], cu(1)), "teacher_continuation", list(c.values()),
             "student_continuation", list(c.values()))
    c = b.block("teacher_continuation", rowspec)
    at = b.add(b.const(HEADER), b.mul(c["i"], b.const(ROW)))
    out_at = b.add(b.const(HEADER), b.mul(c["i"], b.const(OUT_ROW)))
    A0, A1, U0lo, U0hi = (b.cast(b.load(c["out"], out_at, offset), "i64") for offset in (32, 40, 80, 88))
    for j in range(3):
        v0, v1 = (b.cast(b.load(c["g"], at, 64+16*j+8*k), "i64") for k in range(2))
        z0, z1 = sub(v0, U0hi), sub(v1, U0lo)
        den0 = select(b.cmp("ge", z0, ci(0)), A1, A0)
        den1 = select(b.cmp("ge", z1, ci(0)), A0, A1)
        lower, upper = quotient(z0, den0, False), quotient(z1, den1, True)
        for k, value in enumerate((lower, upper)):
            b.op("buffer.store.u64.le", [c["out"], b.add(out_at, b.const(160+16*j+8*k)), b.cast(value, "u64")])
    b.jump("certify", list(c.values()))
    c = b.block("student_continuation", rowspec)
    at = b.add(b.const(HEADER), b.mul(c["i"], b.const(ROW)))
    out_at = b.add(b.const(HEADER), b.mul(c["i"], b.const(OUT_ROW)))
    for j in range(6):
        value = b.load(c["g"], at, 64+8*j)
        b.op("buffer.store.u64.le", [c["out"], b.add(out_at, b.const(160+8*j)), value])
    b.jump("certify", list(c.values()))
    c = b.block("certify", rowspec)
    at = b.add(b.const(HEADER), b.mul(c["i"], b.const(ROW)))
    out_at = b.add(b.const(HEADER), b.mul(c["i"], b.const(OUT_ROW)))
    tick, mask = b.load(c["g"], at, 8), b.load(c["g"], at, 16)
    scores = [(ci(0), ci(0))]
    for offset in (160, 176, 192, 128, 144):
        scores.append(tuple(b.cast(b.load(c["out"], out_at, offset+8*k), "i64") for k in range(2)))
    candidate, best = cu(0), ci(0)
    for j in range(1, 6):
        legal = b.cmp("ne", b.binary("bit.and", mask, cu(1 << j)), cu(0))
        better = b.all(legal, b.cmp("gt", scores[j][0], best))
        candidate, best = select(better, cu(j), candidate), select(better, scores[j][0], best)
    proofs = []
    for j in range(6):
        illegal = b.cmp("eq", b.binary("bit.and", mask, cu(1 << j)), cu(0))
        earlier = b.cmp("lt", cu(j), candidate)
        separated = select(earlier, b.cmp("gt", best, scores[j][1]), b.cmp("ge", best, scores[j][1]))
        proofs.append(b.any(illegal, b.cmp("eq", candidate, cu(j)), separated))
    chosen = select(b.all(*proofs), candidate, cu((1 << 64)-1))
    prefix = [b.add(b.cast(c["i"], "u64"), cu(1)), tick, mask, chosen]
    for j, value in enumerate(prefix):
        b.op("buffer.store.u64.le", [c["out"], b.add(out_at, b.const(8*j)), value])
    b.jump("apply_loop", [c[k] for k, _ in common] + [b.add(c["i"], b.const(1))])
    c = b.block("finish", common)
    for j in range(40):
        value = cu(MAGIC_OUT) if j == 0 else cu(OUT_ROW) if j == 3 else fixed(c["g"], 8*j)
        b.op("buffer.store.u64.le", [c["out"], b.const(8*j), value])
    b.ret(b.const(0, "u32"))
    c = b.block("bad_row", [("i", "usize"), ("code", "u32")])
    b.ret(b.add(b.cast(c["i"], "u32"), c["code"]))
    b.end()
    return "\n".join(b.lines) + "\n"


if __name__ == "__main__":
    Path(sys.argv[1]).write_text(source_text())
