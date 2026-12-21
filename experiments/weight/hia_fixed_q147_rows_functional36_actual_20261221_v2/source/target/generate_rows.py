"""SOURCE_ONLY row constructor. source_text emits text; it does not compile or run."""
from hia_builder import Builder
from row_layout import *
from row_ops import Ops
from generate_row_validation import append_validation
from generate_row_cache import append_cache
from generate_row_competitor import append_competitor


def append_entry(b):
    o = Ops(b)
    c = b.fn(TARGET, [("g", "readbuf"), ("expected", "readbuf"), ("out", "mutbuf")],
             ["read", "write", "trap"])
    for name, key in (("ilen", "g"), ("elen", "expected"), ("olen", "out")):
        c[name] = b.op("buffer.len", [c[key]], "usize")
    c = b.guard(b.all(b.cmp("ge", c["ilen"], b.const(INPUT_HEADER)),
                         b.cmp("eq", c["elen"], b.const(INPUT_HEADER))), 2, c)
    for name, offset in (("magic", 0), ("version", 8), ("n", 16), ("row", 24),
                         ("weights", 32), ("wordbytes", 40), ("first", 48), ("total", 56)):
        c[name] = b.load(c["g"], b.const(offset))
    good = [b.cmp("eq", c[name], b.const(value, "u64")) for name, value in
            (("magic", INPUT_MAGIC), ("version", VERSION), ("row", STATE_INPUT),
             ("weights", Q_WORDS), ("wordbytes", 8))]
    good += [b.cmp("eq", b.load(c["g"], b.const(offset)), b.const(value, "u64"))
             for offset, value in ((232, 1), (240, 0), (248, 0))]
    c = b.guard(b.all(*good), 1, c)
    c = b.guard(b.all(
        b.cmp("ge", c["n"], b.const(1, "u64")),
        b.cmp("le", c["n"], b.const(MAX_STATES, "u64")),
        b.cmp("ge", c["total"], b.const(1, "u64")),
        b.cmp("le", c["total"], b.const(MAX_STATES, "u64")),
        b.cmp("le", c["first"], b.const(MAX_STATES, "u64"))), 2, c)
    c = b.guard(b.cmp("le", b.add(c["first"], c["n"]), c["total"]), 2, c)
    ilen = b.add(b.const(INPUT_HEADER + Q_BYTES, "u64"),
                 b.mul(c["n"], b.const(STATE_INPUT, "u64")))
    olen = b.add(b.const(OUTPUT_HEADER, "u64"),
                 b.mul(c["n"], b.const(STATE_OUTPUT, "u64")))
    c = b.guard(b.all(b.cmp("eq", b.cast(c["ilen"], "u64"), ilen),
                         b.cmp("eq", b.cast(c["olen"], "u64"), olen)), 2, c)
    binding = [("g", "readbuf"), ("expected", "readbuf"), ("out", "mutbuf"),
               ("n", "usize"), ("i", "usize")]
    b.jump("binding", [c["g"], c["expected"], c["out"], b.cast(c["n"], "usize"), b.const(0)])
    c = b.block("binding", binding)
    b.branch(b.cmp("lt", c["i"], b.const(INPUT_HEADER // 8)),
             "binding_word", list(c.values()), "weights_start", [c["g"], c["out"], c["n"]])
    c = b.block("binding_word", binding)
    off = b.mul(c["i"], b.const(8))
    c = b.guard(b.cmp("eq", b.load(c["g"], off), b.load(c["expected"], off)), 3, c)
    b.jump("binding", [c["g"], c["expected"], c["out"], c["n"], b.add(c["i"], b.const(1))])
    rows = [("g", "readbuf"), ("out", "mutbuf"), ("n", "usize"), ("i", "usize")]
    c = b.block("weights_start", rows[:-1])
    b.jump("weights", list(c.values()) + [b.const(0)])
    c = b.block("weights", rows)
    b.branch(b.cmp("lt", c["i"], b.const(Q_WORDS)),
             "weight", list(c.values()), "rows_start", [c["g"], c["out"], c["n"]])
    c = b.block("weight", rows)
    word = b.load(c["g"], o.at(c["i"], INPUT_HEADER, 8))
    c = b.guard(b.cmp("lt", o.band(word, MAG), b.const(CAP500, "u64")), 4, c)
    b.jump("weights", [c["g"], c["out"], c["n"], b.add(c["i"], b.const(1))])
    c = b.block("rows_start", rows[:-1])
    b.jump("validate", list(c.values()) + [b.const(0)])
    c = b.block("validate", rows)
    b.branch(b.cmp("lt", c["i"], c["n"]),
             "validate_row", list(c.values()), "validated", [c["g"], c["out"], c["n"]])
    c = b.block("validate_row", rows)
    status = b.call("fixed_row_validate", [c["g"], c["i"]])
    b.branch(b.cmp("eq", status, b.const(0, "u32")),
             "advance_validation", list(c.values()), "failure", [status])
    c = b.block("advance_validation", rows)
    b.jump("validate", [c["g"], c["out"], c["n"], b.add(c["i"], b.const(1))])
    c = b.block("validated", rows[:-1])
    for off, value in ((0, OUTPUT_MAGIC), (8, VERSION), (24, STATE_OUTPUT),
                       (32, OUTPUT_HEADER), (56, 0)):
        o.store(c["out"], b.const(off), b.const(value, "u64"))
    o.store(c["out"], b.const(16), b.cast(c["n"], "u64"))
    for off in (48, 56):
        o.store(c["out"], b.const(off - 8), b.load(c["g"], b.const(off)))
    b.jump("emit", list(c.values()) + [b.const(0)])
    c = b.block("emit", rows)
    b.branch(b.cmp("lt", c["i"], c["n"]), "emit_state", list(c.values()),
             "success", [c["out"]])
    c = b.block("emit_state", rows)
    ibase = o.at(c["i"], INPUT_HEADER + Q_BYTES, STATE_INPUT)
    obase = o.at(c["i"], OUTPUT_HEADER, STATE_OUTPUT)
    global_index = b.add(b.load(c["g"], b.const(48)), b.cast(c["i"], "u64"))
    o.store(c["out"], obase, global_index)
    o.store(c["out"], b.add(obase, b.const(8)), b.load(c["g"], ibase, 408))
    o.store(c["out"], b.add(obase, b.const(16)), b.load(c["g"], ibase, 384))
    for row in range(3):
        score = b.call("fixed_row_cache", [c["g"], c["out"], c["i"], b.const(row)], "u64")
        o.store(c["out"], b.add(obase, b.const(24 + row * 8)), score)
    o.store(c["out"], b.add(obase, b.const(48)), b.load(c["g"], ibase, 392))
    o.store(c["out"], b.add(obase, b.const(56)), b.load(c["g"], ibase, 400))
    for row in range(3):
        # Complete input validation guarantees this helper returns 0.
        b.call("fixed_row_competitor", [c["out"], c["i"], b.const(row)])
    b.jump("emit", [c["g"], c["out"], c["n"], b.add(c["i"], b.const(1))])
    c = b.block("failure", [("status", "u32")])
    b.ret(c["status"])
    c = b.block("success", [("out", "mutbuf")])
    o.store(c["out"], b.const(56), b.const(1, "u64"))
    b.ret(b.const(0, "u32"))
    b.end()


def source_text():
    b = Builder()
    b.lines[0] = "hia-asm.v1 hepta.hia.program.fp64_words_research.v1 fixed_q147_rows_v1"
    append_validation(b)
    append_cache(b)
    append_competitor(b)
    append_entry(b)
    return "\n".join(b.lines) + "\n"
