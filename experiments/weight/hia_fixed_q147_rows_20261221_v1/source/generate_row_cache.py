"""SOURCE_ONLY original48 products and sequential +0 prefixes, followed by bias."""
from row_layout import *
from row_ops import Ops


def append_cache(b):
    o = Ops(b)
    c = b.fn("fixed_row_cache",
             [("g", "readbuf"), ("out", "mutbuf"), ("i", "usize"), ("row", "usize")],
             ["read", "write", "trap"], "u64")
    c["hbase"] = o.at(c["i"], INPUT_HEADER + Q_BYTES, STATE_INPUT)
    c["wbase"] = o.at(c["row"], INPUT_HEADER, 49 * 8)
    c["rbase"] = b.add(o.at(c["i"], OUTPUT_HEADER + 64, STATE_OUTPUT),
                       b.mul(c["row"], b.const(ROW_OUTPUT)))
    o.store(c["out"], b.add(c["rbase"], b.const(PREFIXES_OFFSET)), b.const(0, "u64"))
    walk = [("g", "readbuf"), ("out", "mutbuf"), ("hbase", "usize"),
            ("wbase", "usize"), ("rbase", "usize"), ("k", "usize"), ("acc", "u64")]
    b.jump("walk", [c["g"], c["out"], c["hbase"], c["wbase"], c["rbase"],
                     b.const(0), b.const(0, "u64")])
    c = b.block("walk", walk)
    b.branch(b.cmp("lt", c["k"], b.const(48)),
             "term", list(c.values()), "bias", list(c.values()))
    c = b.block("term", walk)
    delta = b.mul(c["k"], b.const(8))
    weight = b.load(c["g"], b.add(c["wbase"], delta))
    hidden = b.load(c["g"], b.add(c["hbase"], delta))
    product = b.op("f64.bits.mul.rne", [weight, hidden], "u64")
    value = b.op("f64.bits.add.rne", [c["acc"], product], "u64")
    o.store(c["out"], b.add(b.add(c["rbase"], b.const(PRODUCTS_OFFSET)), delta), product)
    o.store(c["out"], b.add(b.add(c["rbase"], b.const(PREFIXES_OFFSET + 8)), delta), value)
    b.jump("walk", [c["g"], c["out"], c["hbase"], c["wbase"], c["rbase"],
                    b.add(c["k"], b.const(1)), value])
    c = b.block("bias", walk)
    bias = b.load(c["g"], c["wbase"], 48 * 8)
    o.store(c["out"], b.add(c["rbase"], b.const(BIAS_OFFSET)), bias)
    b.ret(b.op("f64.bits.add.rne", [c["acc"], bias], "u64"))
    b.end()
