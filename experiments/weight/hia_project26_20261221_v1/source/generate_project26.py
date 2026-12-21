"""Author the 26-limb projection HIA program. Main writes text only.

No scientific input, reference, HIA parser, compiler, machine code or model is
run by this module. The borrowed-byte export is selected by the future host.
"""
from pathlib import Path
from asm_builder import Function
from generate_limb_helpers import args, bitlen_function, compare, shift, subtract
from generate_ratio_helpers import ratio_log2, small_quotient
from generate_ceil import ceil_rank
from reused_scalar_helpers import bit_length, pack_grid
from layout import INPUT_BYTES, OUTPUT_BYTES, WORK_BYTES, INPUT_MAGIC, OUTPUT_MAGIC, VERSION, LIMBS, INPUT_N, INPUT_D, NUMERATOR_BITS, DENOMINATOR_MAX_EXPONENT, K32, MAX_RANK, PAST_RANK


def project():
    loans = [("input", "readbuf"), ("output", "mutbuf"), ("w", "mutbuf")]
    lnames = ["input", "output", "w"]
    f = Function("wsp_f32_project26", loans, returns="u32", effects="read,write,trap")
    b = f.block("entry", loans)
    actual = [b.length("input_len", b.v("input")), b.length("output_len", b.v("output")), b.length("work_len", b.v("w"))]
    conditions = [b.cmp("len_ok_" + str(i), "eq", value, b.c("size_" + str(i), size)) for i, (value, size) in enumerate(zip(actual, [INPUT_BYTES, OUTPUT_BYTES, WORK_BYTES]))]
    both = b.boolean("both", "and", conditions[0], conditions[1]); valid = b.boolean("valid", "and", both, conditions[2])
    b.branch(valid, ("header", args(b, lnames)), ("error_1", args(b, lnames)))
    for code in range(1, 9):
        e = f.block("error_" + str(code), loans); e.ret(e.c("status", code, "u32"))
    b = f.block("header", loans)
    checks = []
    for index, (offset, expected) in enumerate([(0, INPUT_MAGIC), (8, VERSION), (16, INPUT_BYTES), (24, LIMBS), (56, 0)]):
        off, value = b.c("offset_" + str(index), offset), b.c("expected_" + str(index), expected)
        word = b.load("header_" + str(index), b.v("input"), off)
        checks.append(b.cmp("ok_" + str(index), "eq", word, value))
    valid = checks[0]
    for i, check in enumerate(checks[1:]):valid = b.boolean("header_and_" + str(i), "and", valid, check)
    b.branch(valid, ("control", args(b, lnames)), ("error_2", args(b, lnames)))
    b = f.block("control", loans); off, maximum = b.c("off", 32), b.c("maximum", 7)
    control = b.load("control", b.v("input"), off); valid = b.cmp("valid", "le", control, maximum)
    b.branch(valid, ("domain", args(b, lnames) + [control]), ("error_3", args(b, lnames)))
    b = f.block("domain", loans + ["control"])
    lo = b.load("lo", b.v("input"), b.c("lo_offset", 40)); hi = b.load("hi", b.v("input"), b.c("hi_offset", 48))
    order = b.cmp("order", "le", lo, hi); finite = b.cmp("finite", "le", hi, b.c("maximum", MAX_RANK))
    valid = b.boolean("valid", "and", order, finite)
    b.branch(valid, ("numerator", args(b, lnames + ["control"]) + [lo, hi]), ("error_4", args(b, lnames)))
    common = loans + ["control", "lo", "hi"]
    cnames = lnames + ["control", "lo", "hi"]
    b = f.block("numerator", common)
    nb = b.call("nb", "ip26_bitlen_input", [b.v("input"), b.c("nbase", INPUT_N)])
    valid = b.cmp("valid", "le", nb, b.c("maximum", NUMERATOR_BITS))
    b.branch(valid, ("denominator", args(b, cnames) + [nb]), ("error_5", args(b, lnames)))
    b = f.block("denominator", common + ["nb"])
    db = b.call("db", "ip26_bitlen_input", [b.v("input"), b.c("dbase", INPUT_D)])
    zero = b.cmp("zero", "eq", db, b.c("z", 0))
    b.branch(zero, ("error_7", args(b, lnames)), ("den_capacity", args(b, cnames + ["nb"]) + [db]))
    full = common + ["nb", "db"]
    fullnames = cnames + ["nb", "db"]
    b = f.block("den_capacity", full); maxbits = b.c("maxbits", DENOMINATOR_MAX_EXPONENT + 1)
    ok = b.cmp("ok", "le", b.v("db"), maxbits)
    b.branch(ok, ("den_classify", args(b, fullnames)), ("error_6", args(b, lnames)))
    b = f.block("den_classify", full); maxbits, z = b.c("maxbits", DENOMINATOR_MAX_EXPONENT + 1), b.c("z", 0)
    top = b.cmp("top", "eq", b.v("db"), maxbits)
    b.branch(top, ("den_exact_loop", args(b, fullnames) + [z]), ("initialize", args(b, fullnames)))
    b = f.block("den_exact_loop", full + ["i"]); n = b.c("n", LIMBS)
    done = b.cmp("done", "eq", b.v("i"), n)
    b.branch(done, ("initialize", args(b, fullnames)), ("den_exact_word", args(b, fullnames + ["i"])))
    b = f.block("den_exact_word", full + ["i"])
    eight, base, top_index, top_word, z, one = b.c("eight", 8), b.c("base", INPUT_D), b.c("top_index", 16), b.c("top_word", 1 << 51), b.c("z", 0), b.c("one", 1)
    d = b.op("d", "int.mul.checked", [b.v("i"), eight]); off = b.op("off", "int.add.checked", [base, d])
    word = b.load("word", b.v("input"), off); at_top = b.cmp("at_top", "eq", b.v("i"), top_index)
    expected = b.select("expected", at_top, top_word, z); ok = b.cmp("ok", "eq", word, expected)
    ni = b.op("ni", "int.add.checked", [b.v("i"), one])
    b.branch(ok, ("den_exact_loop", args(b, fullnames) + [ni]), ("error_6", args(b, lnames)))
    b = f.block("initialize", full); z8, z = b.c("z8", 0, "u8"), b.c("z", 0)
    b.void("buffer.fill", [b.v("w"), z8]); b.jump("copy_loop", *args(b, fullnames), z)
    b = f.block("copy_loop", full + ["i"]); n = b.c("n", 2 * LIMBS)
    done = b.cmp("done", "eq", b.v("i"), n)
    b.branch(done, ("calculate", args(b, fullnames)), ("copy_word", args(b, fullnames + ["i"])))
    b = f.block("copy_word", full + ["i"]); eight, base, one = b.c("eight", 8), b.c("base", INPUT_N), b.c("one", 1)
    target = b.op("target", "int.mul.checked", [b.v("i"), eight]); source = b.op("source", "int.add.checked", [base, target])
    word = b.load("word", b.v("input"), source); b.store("copy", b.v("w"), target, word)
    ni = b.op("ni", "int.add.checked", [b.v("i"), one]); b.jump("copy_loop", *args(b, fullnames), ni)
    b = f.block("calculate", full); one, two = b.c("one", 1), b.c("two", 2)
    negative = b.op("negative", "bit.and", [b.v("control"), one])
    closed0 = b.op("closed0", "int.shr.checked", [b.v("control"), one]); closed = b.op("closed", "bit.and", [closed0, one])
    direction = b.op("direction", "int.shr.checked", [b.v("control"), two]); reflected = b.op("reflected", "bit.xor", [negative, direction])
    rank = b.call("rank", "ip26_ceil_rank", [b.v("w"), reflected, closed, b.v("nb"), b.v("db")])
    valid = b.cmp("valid", "le", rank, b.c("past", PAST_RANK))
    names = lnames + ["lo", "hi", "nb", "db"]
    fields = loans + ["lo", "hi", "nb", "db"]
    b.branch(valid, ("direction", args(b, names) + [rank, direction]), ("error_8", args(b, lnames)))
    b = f.block("direction", fields + ["rank", "direction"]); z = b.c("z", 0)
    le = b.cmp("le", "ne", b.v("direction"), z)
    b.branch(le, ("le", args(b, names + ["rank"])), ("ge", args(b, names + ["rank"])))
    b = f.block("ge", fields + ["rank"])
    empty = b.cmp("empty", "gt", b.v("rank"), b.v("hi")); tighter = b.cmp("tighter", "gt", b.v("rank"), b.v("lo"))
    lower = b.select("lower", tighter, b.v("rank"), b.v("lo"))
    finalnames = lnames + ["nb", "db", "rank"]
    finalfields = loans + ["nb", "db", "rank"]
    b.branch(empty, ("empty", args(b, finalnames)), ("pack", args(b, finalnames) + [lower, b.v("hi")]))
    b = f.block("le", fields + ["rank"]); maximum = b.c("maximum", MAX_RANK)
    absent = b.cmp("absent", "gt", b.v("rank"), maximum)
    b.branch(absent, ("empty", args(b, finalnames)), ("le_bound", args(b, names + ["rank"])))
    b = f.block("le_bound", fields + ["rank"]); maximum = b.c("maximum", MAX_RANK)
    upper = b.op("upper", "int.sub.checked", [maximum, b.v("rank")]); empty = b.cmp("empty", "lt", upper, b.v("lo"))
    tighter = b.cmp("tighter", "lt", upper, b.v("hi")); selected = b.select("selected", tighter, upper, b.v("hi"))
    b.branch(empty, ("empty", args(b, finalnames)), ("pack", args(b, finalnames) + [b.v("lo"), selected]))
    b = f.block("empty", finalfields); b.jump("write", *args(b, finalnames), b.c("empty", 1))
    b = f.block("pack", finalfields + ["lower", "upper"]); shift = b.c("shift", 32)
    high = b.op("high", "int.shl.checked", [b.v("upper"), shift]); packed = b.op("packed", "bit.or", [high, b.v("lower")])
    b.jump("write", *args(b, finalnames), packed)
    b = f.block("write", finalfields + ["packed"])
    values = [(0, b.c("magic", OUTPUT_MAGIC)), (8, b.c("version", VERSION)), (24, b.v("packed")), (32, b.v("rank")), (40, b.v("nb")), (48, b.v("db")), (56, b.c("reserved", 0)), (16, b.c("done", 1))]
    for i, (offset, value) in enumerate(values):b.store("write_" + str(i), b.v("output"), b.c("offset_" + str(i), offset), value)
    b.ret(b.c("status", 0, "u32"))
    return f


def source_text():
    functions = [bit_length(), pack_grid(), bitlen_function("ip26_bitlen_input", "input", "readbuf"), bitlen_function("ip26_bitlen_work", "w", "mutbuf"), compare(), shift(), subtract(), ratio_log2(), small_quotient(), ceil_rank(), project()]
    return "hia-asm.v1 hepta.hia.program.v9 wsp_project26_v1\n" + "\n".join(f.render() for f in functions) + "\n"


if __name__ == "__main__":
    destination = Path(__file__).with_name("project26.hepta")
    with destination.open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(source_text())
