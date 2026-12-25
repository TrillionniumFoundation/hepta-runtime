# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""HIA codelease kernel for the original bounded scalar recursion semantics."""
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent / "native"))
from hia_builder import Builder
from recursive_contract import HEADER, ROW, OUT_HEADER, MAGIC_IN, MAGIC_OUT, PROFILE_SHA, Q, MAX_EVENTS

TARGET = "hia_ndu_recursive_scalar_q32_v1"


def source_text():
    b = Builder()
    b.lines[0] = "hia-asm.v1 hepta.hia.program.v9 ndu_recursive_scalar_q32_v1"
    spec = [("g", "readbuf"), ("out", "mutbuf")]
    c = b.fn(TARGET, spec, ["read", "write", "trap"])
    c["glen"] = b.op("buffer.len", [c["g"]], "usize")
    c["olen"] = b.op("buffer.len", [c["out"]], "usize")
    c = b.guard(b.cmp("ge", c["glen"], b.const(HEADER)), 10, c)

    def fixed(g, offset, signed=False):
        value = b.load(g, b.const(offset))
        return b.cast(value, "i64") if signed else value

    def nonzero(words):
        return b.any(*(b.cmp("ne", word, b.const(0, "u64")) for word in words))

    def select(test, yes, no):
        return b.op("select", [test, yes, no], yes.typ)

    h = [fixed(c["g"], 8 * j) for j in range(40)]
    checks = [b.cmp("eq", h[j], b.const(v, "u64")) for j, v in
              ((0, MAGIC_IN), (1, 1), (3, ROW), (4, 32), (8, 0), (9, 0), (38, 0), (39, 0))]
    checks += [b.cmp("eq", h[30 + j], b.const(v, "u64"))
               for j, v in enumerate(struct.unpack("<4Q", bytes.fromhex(PROFILE_SHA)))]
    c["n"] = b.cast(h[2], "usize")
    c["lo"], c["hi"], c["terminal"] = (b.cast(h[j], "i64") for j in (6, 7, 5))
    c = b.guard(b.all(*checks), 10, c)
    c = b.guard(b.all(b.cmp("ge", c["n"], b.const(1)),
                     b.cmp("le", c["n"], b.const(MAX_EVENTS))), 11, c)
    c = b.guard(b.all(
        b.cmp("eq", c["glen"], b.add(b.const(HEADER), b.mul(c["n"], b.const(ROW)))),
        b.cmp("eq", c["olen"], b.add(b.const(OUT_HEADER), b.mul(b.add(c["n"], b.const(1)), b.const(8))))), 12, c)
    c = b.guard(b.all(b.cmp("lt", c["lo"], c["hi"]),
                     b.cmp("le", c["lo"], c["terminal"]),
                     b.cmp("le", c["terminal"], c["hi"])), 13, c)
    c = b.guard(b.all(*(nonzero([fixed(c["g"], start + 8 * j) for j in range(4)])
                        for start in (80, 112, 144, 176, 208, 272))), 14, c)
    common = spec + [("n", "usize"), ("lo", "i64"), ("hi", "i64")]
    validate = common + [("i", "usize")]
    b.jump("validate_loop", [c[k] for k, _ in common] + [b.const(0)])
    c = b.block("validate_loop", validate)
    b.branch(b.cmp("lt", c["i"], c["n"]), "validate_row", list(c.values()),
             "validated", [c[k] for k, _ in common])
    c = b.block("validate_row", validate)
    at = b.add(b.const(HEADER), b.mul(c["i"], b.const(ROW)))
    row = [b.load(c["g"], at, 8 * j) for j in range(12)]
    b.branch(b.all(b.cmp("eq", row[0], b.add(b.cast(c["i"], "u64"), b.const(1, "u64"))),
                   b.cmp("eq", row[3], b.const(0, "u64"))),
             "validate_digests", list(c.values()), "bad_row", [c["i"], b.const(1000, "u32")])
    c = b.block("validate_digests", validate)
    at = b.add(b.const(HEADER), b.mul(c["i"], b.const(ROW)))
    digests = [b.load(c["g"], at, 32 + 8 * j) for j in range(8)]
    duplicate = validate + [("j", "usize")]
    b.branch(b.all(nonzero(digests[:4]), nonzero(digests[4:])),
             "duplicate_loop", list(c.values()) + [b.const(0)],
             "bad_row", [c["i"], b.const(2000, "u32")])
    c = b.block("duplicate_loop", duplicate)
    b.branch(b.cmp("lt", c["j"], c["i"]), "duplicate_check", list(c.values()),
             "validate_discount", [c[k] for k, _ in validate])
    c = b.block("duplicate_check", duplicate)
    current = b.add(b.const(HEADER + 32), b.mul(c["i"], b.const(ROW)))
    previous = b.add(b.const(HEADER + 32), b.mul(c["j"], b.const(ROW)))
    different = b.any(*(b.cmp("ne", b.load(c["g"], current, j * 8),
                             b.load(c["g"], previous, j * 8)) for j in range(4)))
    b.branch(different, "duplicate_loop", [c[k] for k, _ in validate] + [b.add(c["j"], b.const(1))],
             "bad_row", [c["i"], b.const(3000, "u32")])
    c = b.block("validate_discount", validate)
    at = b.add(b.const(HEADER), b.mul(c["i"], b.const(ROW)))
    discount = b.load(c["g"], at, 16)
    b.branch(b.cmp("le", discount, b.const(Q, "u64")), "validate_instant", list(c.values()),
             "bad_row", [c["i"], b.const(4000, "u32")])
    c = b.block("validate_instant", validate)
    at = b.add(b.const(HEADER), b.mul(c["i"], b.const(ROW)))
    instant = b.cast(b.load(c["g"], at, 8), "i64")
    b.branch(b.all(b.cmp("ge", instant, c["lo"]), b.cmp("le", instant, c["hi"])),
             "validate_loop", [c[k] for k, _ in common] + [b.add(c["i"], b.const(1))],
             "bad_row", [c["i"], b.const(5000, "u32")])
    c = b.block("validated", common)
    terminal = fixed(c["g"], 40, True)
    b.op("buffer.store.u64.le", [c["out"], b.add(b.const(OUT_HEADER), b.mul(c["n"], b.const(8))),
                                b.cast(terminal, "u64")])
    apply = common + [("i", "usize"), ("next", "i64"), ("projections", "u64")]
    finish = common + [("projections", "u64")]
    b.jump("apply_loop", [c[k] for k, _ in common] + [c["n"], terminal, b.const(0, "u64")])
    c = b.block("apply_loop", apply)
    b.branch(b.cmp("gt", c["i"], b.const(0)), "apply_row", list(c.values()),
             "finish", [c[k] for k, _ in finish])
    c = b.block("apply_row", apply)
    index = b.binary("int.sub.checked", c["i"], b.const(1))
    at = b.add(b.const(HEADER), b.mul(index, b.const(ROW)))
    instant, discount = b.cast(b.load(c["g"], at, 8), "i64"), b.load(c["g"], at, 16)
    negative = b.cmp("lt", c["next"], b.const(0, "i64"))
    unsigned = b.cast(c["next"], "u64")
    magnitude = select(negative, b.binary("int.sub.wrap", b.const(0, "u64"), unsigned), unsigned)
    high = b.binary("int.shr.checked", magnitude, b.const(32, "u64"))
    low = b.binary("bit.and", magnitude, b.const(Q - 1, "u64"))
    high_product, low_product = b.mul(discount, high), b.mul(discount, low)
    quotient = b.add(high_product, b.binary("int.shr.checked", low_product, b.const(32, "u64")))
    remainder = b.binary("bit.and", low_product, b.const(Q - 1, "u64"))
    odd = b.cmp("ne", b.binary("bit.and", quotient, b.const(1, "u64")), b.const(0, "u64"))
    round_up = b.any(b.cmp("gt", remainder, b.const(Q // 2, "u64")),
                     b.all(b.cmp("eq", remainder, b.const(Q // 2, "u64")), odd))
    rounded = b.add(quotient, select(round_up, b.const(1, "u64"), b.const(0, "u64")))
    continuation = b.cast(select(negative, b.binary("int.sub.wrap", b.const(0, "u64"), rounded), rounded), "i64")
    clipping = common + [("i", "usize"), ("instant", "i64"), ("continuation", "i64"), ("projections", "u64")]
    clip_args = [c[k] for k, _ in common] + [index, instant, continuation, c["projections"]]
    b.branch(b.cmp("ge", continuation, b.const(0, "i64")), "clip_upper", clip_args, "clip_lower", clip_args)
    emit = common + [("i", "usize"), ("value", "i64"), ("projections", "u64")]
    for name, bound, comparison in (("clip_upper", "hi", "gt"), ("clip_lower", "lo", "lt")):
        c = b.block(name, clipping)
        threshold = b.binary("int.sub.checked", c[bound], c["continuation"])
        b.branch(b.cmp(comparison, c["instant"], threshold), "emit",
                 [c[k] for k, _ in common] + [c["i"], c[bound], b.add(c["projections"], b.const(1, "u64"))],
                 "add_in_bounds", list(c.values()))
    c = b.block("add_in_bounds", clipping)
    value = b.add(c["instant"], c["continuation"])
    b.jump("emit", [c[k] for k, _ in common] + [c["i"], value, c["projections"]])
    c = b.block("emit", emit)
    b.op("buffer.store.u64.le", [c["out"], b.add(b.const(OUT_HEADER), b.mul(c["i"], b.const(8))),
                                b.cast(c["value"], "u64")])
    b.jump("apply_loop", [c[k] for k, _ in common] + [c["i"], c["value"], c["projections"]])
    c = b.block("finish", finish)
    header = [b.const(MAGIC_OUT, "u64"), b.const(1, "u64"), b.cast(c["n"], "u64"),
              c["projections"], b.const(32, "u64"), b.const(0, "u64"), b.const(0, "u64"), b.const(0, "u64")]
    header += [fixed(c["g"], 80 + 8 * j) for j in range(28)]
    for j, value in enumerate(header):
        b.op("buffer.store.u64.le", [c["out"], b.const(8 * j), value])
    b.ret(b.const(0, "u32"))
    c = b.block("bad_row", [("i", "usize"), ("code", "u32")])
    b.ret(b.add(b.cast(c["i"], "u32"), c["code"]))
    b.end()
    return "\n".join(b.lines) + "\n"


if __name__ == "__main__":
    Path(sys.argv[1]).write_text(source_text())
