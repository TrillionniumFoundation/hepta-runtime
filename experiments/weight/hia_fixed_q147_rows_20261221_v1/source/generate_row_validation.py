"""SOURCE_ONLY complete per-state input validation before the first output store."""
from row_layout import *
from row_ops import Ops


def append_validation(b):
    o = Ops(b)
    c = b.fn("fixed_row_validate", [("g", "readbuf"), ("i", "usize")],
             ["read", "trap"])
    c["base"] = o.at(c["i"], INPUT_HEADER + Q_BYTES, STATE_INPUT)
    walk = [("g", "readbuf"), ("base", "usize"), ("k", "usize")]
    b.jump("hidden", [c["g"], c["base"], b.const(0)])
    c = b.block("hidden", walk)
    b.branch(b.cmp("lt", c["k"], b.const(48)),
             "hidden_word", list(c.values()), "fixed", [c["g"], c["base"]])
    c = b.block("hidden_word", walk)
    word = b.load(c["g"], b.add(c["base"], b.mul(c["k"], b.const(8))))
    c = b.guard(b.cmp("le", o.band(word, MAG), b.const(ONE, "u64")), 5, c)
    b.jump("hidden", [c["g"], c["base"], b.add(c["k"], b.const(1))])
    c = b.block("fixed", [("g", "readbuf"), ("base", "usize")])
    c = b.guard(b.cmp("eq", b.load(c["g"], c["base"], 384), b.const(0, "u64")), 5, c)
    for offset in (392, 400):
        word = b.load(c["g"], c["base"], offset)
        c = b.guard(b.cmp("lt", o.band(word, MAG), b.const(CAP500, "u64")), 5, c)
    mask = b.load(c["g"], c["base"], 408)
    c = b.guard(b.all(b.cmp("ge", mask, b.const(1, "u64")),
                         b.cmp("le", mask, b.const(63, "u64"))), 6, c)
    b.ret(b.const(0, "u32"))
    b.end()
