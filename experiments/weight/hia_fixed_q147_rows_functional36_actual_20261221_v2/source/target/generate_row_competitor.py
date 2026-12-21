"""SOURCE_ONLY first-legal fixed competitor and tie-aware binary64 threshold."""
from row_layout import *
from row_ops import Ops


def append_competitor(b):
    o = Ops(b)
    c = b.fn("fixed_row_competitor",
             [("out", "mutbuf"), ("i", "usize"), ("row", "usize")],
             ["read", "write", "trap"])
    c["sbase"] = o.at(c["i"], OUTPUT_HEADER, STATE_OUTPUT)
    c["rbase"] = b.add(b.add(c["sbase"], b.const(64)),
                       b.mul(c["row"], b.const(ROW_OUTPUT)))
    c["target"] = b.add(b.cast(c["row"], "u64"), b.const(1, "u64"))
    c["mask"] = b.load(c["out"], c["sbase"], 8)
    walk = [("out", "mutbuf"), ("sbase", "usize"), ("rbase", "usize"),
            ("row", "usize"), ("target", "u64"), ("mask", "u64"),
            ("a", "u64"), ("best", "u64"), ("word", "u64")]
    b.jump("actions", [c["out"], c["sbase"], c["rbase"], c["row"], c["target"], c["mask"],
                       b.const(0, "u64"), b.const(U64_MAX, "u64"), b.const(0, "u64")])
    c = b.block("actions", walk)
    b.branch(b.cmp("lt", c["a"], b.const(6, "u64")),
             "action", list(c.values()), "write", list(c.values()))
    c = b.block("action", walk)
    shifted = b.binary("int.shr.checked", c["mask"], c["a"])
    legal = b.cmp("ne", o.band(shifted, 1), b.const(0, "u64"))
    eligible = b.all(legal, b.cmp("ne", c["a"], c["target"]))
    b.branch(eligible, "candidate", list(c.values()),
             "advance", list(c.values()))
    c = b.block("candidate", walk)
    off = b.add(b.add(c["sbase"], b.const(16)),
                b.mul(b.cast(c["a"], "usize"), b.const(8)))
    word = b.load(c["out"], off)
    better = b.any(b.cmp("eq", c["best"], b.const(U64_MAX, "u64")),
                   b.cmp("gt", o.numeric_key(word), o.numeric_key(c["word"])))
    best = o.choose(better, c["a"], c["best"])
    bestword = o.choose(better, word, c["word"])
    b.jump("advance", [c["out"], c["sbase"], c["rbase"], c["row"], c["target"],
                        c["mask"], c["a"], best, bestword])
    c = b.block("advance", walk)
    b.jump("actions", [c["out"], c["sbase"], c["rbase"], c["row"], c["target"], c["mask"],
                       b.add(c["a"], b.const(1, "u64")), c["best"], c["word"]])
    c = b.block("write", walk)
    shifted = b.binary("int.shr.checked", c["mask"], c["target"])
    legal = b.cmp("ne", o.band(shifted, 1), b.const(0, "u64"))
    exists = b.cmp("ne", c["best"], b.const(U64_MAX, "u64"))
    present = b.all(legal, exists)
    strict = b.all(present, b.cmp("gt", c["target"], c["best"]))
    stepped = o.next_numeric(c["word"])
    cut = o.choose(strict, stepped, c["word"])
    threshold = o.choose(present, cut, b.const(0, "u64"))
    for offset, value in (
        (0, b.cast(c["row"], "u64")), (8, c["target"]), (16, c["best"]),
        (24, o.flag(legal)), (32, o.flag(present)), (40, threshold),
        (48, o.flag(strict)), (56, b.const(0, "u64"))
    ):
        o.store(c["out"], b.add(c["rbase"], b.const(offset)), value)
    b.ret(b.const(0, "u32"))
    b.end()
