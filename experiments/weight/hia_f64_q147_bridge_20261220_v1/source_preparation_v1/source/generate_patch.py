"""Append typed F64 word patch. All validation precedes any output write."""
from f64_layout import *

def append_patch(b):
    def at(i, start, width):
        return b.add(b.const(start), b.mul(i, b.const(width)))
    def band(x, mask):
        return b.binary("bit.and", x, b.const(mask, x.typ))
    c = b.fn("q64_validate_edit", [
        ("snap", "readbuf"), ("request", "readbuf"), ("i", "usize"),
        ("previous_end", "u64")
    ], ["read", "trap"])
    c["base"] = at(c["i"], PATCH_HEADER, PATCH_RECORD_BYTES)
    for key, offset in [("index", 0), ("offset", 8), ("before", 16), ("after", 24)]:
        c[key] = b.load(c["request"], c["base"], offset)
    c = b.guard(b.all(b.cmp("lt", c["index"], b.const(Q_WORDS, "u64")),
                     b.cmp("ge", c["offset"], c["previous_end"])), 5, c)
    c = b.guard(b.cmp("eq", c["offset"], b.mul(c["index"], b.const(8, "u64"))), 5, c)
    actual = b.load(c["snap"], b.cast(c["offset"], "usize"))
    c = b.guard(b.cmp("eq", actual, c["before"]), 6, c)
    c = b.guard(b.all(
        b.cmp("le", band(c["before"], MAG), b.const(WEIGHT_CAP, "u64")),
        b.cmp("le", band(c["after"], MAG), b.const(WEIGHT_CAP, "u64"))
    ), 7, c)
    b.ret(b.const(0, "u32"))
    b.end()

    c = b.fn("hia_f64_q147_patch_v1", [
        ("snapshot", "readbuf"), ("request", "readbuf"),
        ("expected", "readbuf"), ("out", "mutbuf")
    ], ["read", "write", "trap"])
    for key, name in [("slen", "snapshot"), ("rlen", "request"),
                      ("elen", "expected"), ("olen", "out")]:
        c[key] = b.op("buffer.len", [c[name]], "usize")
    c = b.guard(b.all(
        b.cmp("eq", c["slen"], b.const(HEAD_BYTES)),
        b.cmp("eq", c["olen"], b.const(HEAD_BYTES)),
        b.cmp("ge", c["rlen"], b.const(PATCH_HEADER)),
        b.cmp("eq", c["elen"], b.const(PATCH_HEADER))
    ), 2, c)
    fields = [("magic", 0), ("version", 8), ("n", 16), ("record", 24),
              ("width", 32), ("extent", 40), ("first", 48), ("limit", 56),
              ("generation", 256), ("next", 264), ("direction", 272),
              ("profile", 280)]
    for key, offset in fields:
        c[key] = b.load(c["request"], b.const(offset))
    good = [b.cmp("eq", c[key], b.const(value, "u64")) for key, value in [
        ("magic", PATCH_MAGIC), ("version", 1), ("record", PATCH_RECORD_BYTES),
        ("width", 8), ("extent", HEAD_BYTES), ("first", 0),
        ("limit", Q_WORDS), ("profile", 1)]]
    c = b.guard(b.all(*good), 1, c)
    c = b.guard(b.all(b.cmp("ge", c["n"], b.const(1, "u64")),
                     b.cmp("le", c["n"], b.const(MAX_EDITS, "u64"))), 2, c)
    expected_len = b.add(b.const(PATCH_HEADER, "u64"),
                         b.mul(c["n"], b.const(PATCH_RECORD_BYTES, "u64")))
    c = b.guard(b.cmp("eq", b.cast(c["rlen"], "u64"), expected_len), 2, c)
    state = [("snapshot", "readbuf"), ("request", "readbuf"), ("expected", "readbuf"),
             ("out", "mutbuf"), ("n", "usize"), ("i", "usize")]
    b.jump("binding", [c["snapshot"], c["request"], c["expected"], c["out"],
                        b.cast(c["n"], "usize"), b.const(0)])
    c = b.block("binding", state)
    b.branch(b.cmp("lt", c["i"], b.const(PATCH_HEADER // 8)),
             "binding_word", list(c.values()), "generations",
             [c["snapshot"], c["request"], c["out"], c["n"]])
    c = b.block("binding_word", state)
    off = b.mul(c["i"], b.const(8))
    c = b.guard(b.cmp("eq", b.load(c["request"], off), b.load(c["expected"], off)), 3, c)
    b.jump("binding", [c["snapshot"], c["request"], c["expected"], c["out"],
                      c["n"], b.add(c["i"], b.const(1))])
    base = [("snapshot", "readbuf"), ("request", "readbuf"), ("out", "mutbuf"), ("n", "usize")]
    c = b.block("generations", base)
    c["generation"] = b.load(c["request"], b.const(256))
    c["next"] = b.load(c["request"], b.const(264))
    c["direction"] = b.load(c["request"], b.const(272))
    c = b.guard(b.all(
        b.cmp("lt", c["generation"], b.const(U64_MAX, "u64")),
        b.cmp("le", c["direction"], b.const(1, "u64"))
    ), 4, c)
    c = b.guard(b.cmp("eq", c["next"], b.add(c["generation"], b.const(1, "u64"))), 4, c)
    walk = base + [("i", "usize"), ("previous_end", "u64")]
    b.jump("validate", [c[k] for k, _ in base] + [b.const(0), b.const(0, "u64")])
    c = b.block("validate", walk)
    b.branch(b.cmp("lt", c["i"], c["n"]), "edit", list(c.values()),
             "validated", [c[k] for k, _ in base])
    c = b.block("edit", walk)
    status = b.call("q64_validate_edit", [c["snapshot"], c["request"], c["i"], c["previous_end"]])
    b.branch(b.cmp("eq", status, b.const(0, "u32")), "advance", list(c.values()),
             "failure", [status])
    c = b.block("advance", walk)
    off = b.load(c["request"], at(c["i"], PATCH_HEADER, PATCH_RECORD_BYTES), 8)
    b.jump("validate", [c[k] for k, _ in base] +
           [b.add(c["i"], b.const(1)), b.add(off, b.const(8, "u64"))])
    c = b.block("validated", base)
    b.op("buffer.copy", [c["out"], c["snapshot"], b.const(HEAD_BYTES)])
    b.jump("write", [c["request"], c["out"], c["n"], b.const(0)])
    writing = [("request", "readbuf"), ("out", "mutbuf"), ("n", "usize"), ("i", "usize")]
    c = b.block("write", writing)
    b.branch(b.cmp("lt", c["i"], c["n"]), "word", list(c.values()), "success", [])
    c = b.block("word", writing)
    position = at(c["i"], PATCH_HEADER, PATCH_RECORD_BYTES)
    off = b.load(c["request"], position, 8)
    value = b.load(c["request"], position, 24)
    b.op("buffer.store.u64.le", [c["out"], b.cast(off, "usize"), value])
    b.jump("write", [c["request"], c["out"], c["n"], b.add(c["i"], b.const(1))])
    c = b.block("failure", [("status", "u32")])
    b.ret(c["status"])
    b.block("success", [])
    b.ret(b.const(0, "u32"))
    b.end()
