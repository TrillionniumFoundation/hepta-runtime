"""Append independent load64/97-RNE HIA head functions; source emission only."""
from f64_layout import *

def append_head(b):
    def at(i, start, width):
        return b.add(b.const(start), b.mul(i, b.const(width)))
    def band(x, mask):
        return b.binary("bit.and", x, b.const(mask, x.typ))
    def store(out, offset, value):
        b.op("buffer.store.u64.le", [out, offset, value])
    def fpadd(x, y):
        return b.op("f64.bits.add.rne", [x, y], "u64")
    def fpmul(x, y):
        return b.op("f64.bits.mul.rne", [x, y], "u64")

    # Each term reads the actual uint64 parameter word. There is no F32 cast.
    c = b.fn("q64_sequential_dot48", [
        ("g", "readbuf"), ("hbase", "usize"), ("head", "usize")
    ], ["read", "trap"], "u64")
    c["wbase"] = at(c["head"], HEAD_HEADER, 49 * 8)
    walk = [("g", "readbuf"), ("hbase", "usize"),
            ("wbase", "usize"), ("k", "usize"), ("acc", "u64")]
    b.jump("walk", [c["g"], c["hbase"], c["wbase"], b.const(0), b.const(0, "u64")])
    c = b.block("walk", walk)
    b.branch(b.cmp("lt", c["k"], b.const(48)), "term", list(c.values()), "bias", list(c.values()))
    c = b.block("term", walk)
    delta = b.mul(c["k"], b.const(8))
    w = b.load(c["g"], b.add(c["wbase"], delta))
    h = b.load(c["g"], b.add(c["hbase"], delta))
    value = fpadd(c["acc"], fpmul(w, h))
    b.jump("walk", [c["g"], c["hbase"], c["wbase"], b.add(c["k"], b.const(1)), value])
    c = b.block("bias", walk)
    b.ret(fpadd(c["acc"], b.load(c["g"], c["wbase"], 48 * 8)))
    b.end()

    c = b.fn("q64_validate_row", [("g", "readbuf"), ("i", "usize")], ["read", "trap"])
    c["base"] = at(c["i"], HEAD_HEADER + WEIGHTS_BYTES, ROW_BYTES)
    walk = [("g", "readbuf"), ("base", "usize"), ("k", "usize")]
    b.jump("hidden", [c["g"], c["base"], b.const(0)])
    c = b.block("hidden", walk)
    b.branch(b.cmp("lt", c["k"], b.const(49)), "hidden_word", list(c.values()),
             "fixed", [c["g"], c["base"]])
    c = b.block("hidden_word", walk)
    word = b.load(c["g"], b.add(c["base"], b.mul(c["k"], b.const(8))))
    c = b.guard(b.cmp("le", band(word, MAG), b.const(ONE, "u64")), 5, c)
    word = b.load(c["g"], b.add(c["base"], b.mul(c["k"], b.const(8))))
    c = b.guard(b.any(b.cmp("ne", c["k"], b.const(48)),
                         b.cmp("eq", word, b.const(ONE, "u64"))), 5, c)
    b.jump("hidden", [c["g"], c["base"], b.add(c["k"], b.const(1))])
    c = b.block("fixed", [("g", "readbuf"), ("base", "usize")])
    c = b.guard(b.cmp("eq", b.load(c["g"], c["base"], 392), b.const(0, "u64")), 5, c)
    for offset in (400, 408):
        word = b.load(c["g"], c["base"], offset)
        c = b.guard(b.cmp("ne", band(word, EXP), b.const(EXP, "u64")), 5, c)
    mask = b.load(c["g"], c["base"], 416)
    c = b.guard(b.all(b.cmp("ge", mask, b.const(1, "u64")),
                     b.cmp("le", mask, b.const(63, "u64"))), 6, c)
    b.ret(b.const(0, "u32"))
    b.end()

    c = b.fn("hia_saved_head_f64_seq48_v1", [
        ("g", "readbuf"), ("expected", "readbuf"), ("out", "mutbuf")
    ], ["read", "write", "trap"])
    for name, key in (("ilen", "g"), ("elen", "expected"), ("olen", "out")):
        c[name] = b.op("buffer.len", [c[key]], "usize")
    c = b.guard(b.all(b.cmp("ge", c["ilen"], b.const(HEAD_HEADER)),
                     b.cmp("eq", c["elen"], b.const(HEAD_HEADER))), 2, c)
    fields = [("magic", 0), ("version", 8), ("n", 16), ("row", 24),
              ("weights", 32), ("word_bytes", 40), ("first", 48), ("total", 56)]
    for name, offset in fields:
        c[name] = b.load(c["g"], b.const(offset))
    good = [b.cmp("eq", c[name], b.const(value, "u64")) for name, value in [
        ("magic", HEAD_MAGIC), ("version", 1), ("row", ROW_BYTES),
        ("weights", Q_WORDS), ("word_bytes", 8)]]
    good += [b.cmp("eq", b.load(c["g"], b.const(offset)), b.const(value, "u64"))
             for offset, value in [(232, 1), (240, 0), (248, 0)]]
    c = b.guard(b.all(*good), 1, c)
    c = b.guard(b.all(
        b.cmp("ge", c["n"], b.const(1, "u64")),
        b.cmp("le", c["n"], b.const(MAX_ROWS, "u64")),
        b.cmp("ge", c["total"], b.const(1, "u64")),
        b.cmp("le", c["total"], b.const(MAX_TOTAL_ROWS, "u64")),
        b.cmp("le", c["first"], b.const(MAX_TOTAL_ROWS, "u64"))
    ), 2, c)
    c = b.guard(b.cmp("le", b.add(c["first"], c["n"]), c["total"]), 2, c)
    ilen = b.add(b.const(HEAD_HEADER + WEIGHTS_BYTES, "u64"),
                 b.mul(c["n"], b.const(ROW_BYTES, "u64")))
    olen = b.add(b.const(48, "u64"), b.mul(c["n"], b.const(56, "u64")))
    c = b.guard(b.all(b.cmp("eq", b.cast(c["ilen"], "u64"), ilen),
                     b.cmp("eq", b.cast(c["olen"], "u64"), olen)), 2, c)
    state = [("g", "readbuf"), ("expected", "readbuf"), ("out", "mutbuf"),
             ("n", "usize"), ("i", "usize")]
    b.jump("binding", [c["g"], c["expected"], c["out"], b.cast(c["n"], "usize"), b.const(0)])
    c = b.block("binding", state)
    b.branch(b.cmp("lt", c["i"], b.const(HEAD_HEADER // 8)), "binding_word", list(c.values()),
             "weights_start", [c["g"], c["out"], c["n"]])
    c = b.block("binding_word", state)
    off = b.mul(c["i"], b.const(8))
    c = b.guard(b.cmp("eq", b.load(c["g"], off), b.load(c["expected"], off)), 3, c)
    b.jump("binding", [c["g"], c["expected"], c["out"], c["n"], b.add(c["i"], b.const(1))])
    rows = [("g", "readbuf"), ("out", "mutbuf"), ("n", "usize"), ("i", "usize")]
    c = b.block("weights_start", rows[:-1])
    b.jump("weights", list(c.values()) + [b.const(0)])
    c = b.block("weights", rows)
    b.branch(b.cmp("lt", c["i"], b.const(Q_WORDS)), "weight", list(c.values()),
             "rows_start", [c["g"], c["out"], c["n"]])
    c = b.block("weight", rows)
    word = b.load(c["g"], at(c["i"], HEAD_HEADER, 8))
    c = b.guard(b.cmp("le", band(word, MAG), b.const(WEIGHT_CAP, "u64")), 4, c)
    b.jump("weights", [c["g"], c["out"], c["n"], b.add(c["i"], b.const(1))])
    c = b.block("rows_start", rows[:-1])
    b.jump("validate", list(c.values()) + [b.const(0)])
    c = b.block("validate", rows)
    b.branch(b.cmp("lt", c["i"], c["n"]), "validate_row", list(c.values()),
             "validated", [c["g"], c["out"], c["n"]])
    c = b.block("validate_row", rows)
    status = b.call("q64_validate_row", [c["g"], c["i"]])
    b.branch(b.cmp("eq", status, b.const(0, "u32")), "advance", list(c.values()), "failure", [status])
    c = b.block("advance", rows)
    b.jump("validate", [c["g"], c["out"], c["n"], b.add(c["i"], b.const(1))])
    c = b.block("validated", rows[:-1])
    for offset, value in [(0, ARGMAX_MAGIC), (8, 1), (24, 6), (32, 56), (40, 0)]:
        store(c["out"], b.const(offset), b.const(value, "u64"))
    store(c["out"], b.const(16), b.cast(c["n"], "u64"))
    b.jump("emit", list(c.values()) + [b.const(0)])
    c = b.block("emit", rows)
    b.branch(b.cmp("lt", c["i"], c["n"]), "emit_row", list(c.values()), "success", [])
    c = b.block("emit_row", rows)
    base = at(c["i"], HEAD_HEADER + WEIGHTS_BYTES, ROW_BYTES)
    outbase = at(c["i"], 48, 56)
    store(c["out"], outbase, b.load(c["g"], base, 416))
    store(c["out"], b.add(outbase, b.const(8)), b.load(c["g"], base, 392))
    for head in range(3):
        value = b.call("q64_sequential_dot48", [c["g"], base, b.const(head)], "u64")
        store(c["out"], b.add(outbase, b.const(16 + 8 * head)), value)
    store(c["out"], b.add(outbase, b.const(40)), b.load(c["g"], base, 400))
    store(c["out"], b.add(outbase, b.const(48)), b.load(c["g"], base, 408))
    b.jump("emit", [c["g"], c["out"], c["n"], b.add(c["i"], b.const(1))])
    c = b.block("failure", [("status", "u32")])
    b.ret(c["status"])
    b.block("success", [])
    b.ret(b.const(0, "u32"))
    b.end()
