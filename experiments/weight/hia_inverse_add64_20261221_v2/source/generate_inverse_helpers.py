"""SOURCE_ONLY integer helper generators. Imported without invoking a generator."""
from asm_builder import Function
from generate_limb_helpers import args
from layout import LIMBS, FRACTION


def copy_magnitude():
    fields = [("w", "mutbuf"), "src", "dst"]
    f = Function("ia64_copy", fields, effects="read,write,trap")
    b = f.block("entry", fields); b.jump("loop", *args(b, ["w", "src", "dst"]), b.c("zero", 0))
    state = fields + ["i"]
    b = f.block("loop", state); done = b.cmp("done", "eq", b.v("i"), b.c("limbs", LIMBS))
    b.branch(done, ("done", [b.v("w")]), ("copy", args(b, ["w", "src", "dst", "i"])))
    b = f.block("copy", state)
    delta = b.op("delta", "int.mul.checked", [b.v("i"), b.c("eight", 8)])
    src = b.op("source", "int.add.checked", [b.v("src"), delta])
    dst = b.op("destination", "int.add.checked", [b.v("dst"), delta])
    word = b.load("word", b.v("w"), src); b.store("copy", b.v("w"), dst, word)
    nxt = b.op("next", "int.add.checked", [b.v("i"), b.c("one", 1)])
    b.jump("loop", *args(b, ["w", "src", "dst"]), nxt)
    b = f.block("done", [("w", "mutbuf")]); b.ret(b.c("ok", 0))
    return f


def add_magnitude():
    """a += b with complete carry. Private slots are distinct and 26 words."""
    fields = [("w", "mutbuf"), "a", "b"]
    f = Function("ia64_add_magnitude", fields, effects="read,write,trap")
    b = f.block("entry", fields); zero = b.c("zero", 0)
    b.jump("loop", *args(b, ["w", "a", "b"]), zero, zero)
    state = fields + ["i", "carry"]
    b = f.block("loop", state); done = b.cmp("done", "eq", b.v("i"), b.c("limbs", LIMBS))
    b.branch(done, ("done", [b.v("w"), b.v("carry")]), ("word", args(b, ["w", "a", "b", "i", "carry"])))
    b = f.block("word", state)
    delta = b.op("delta", "int.mul.checked", [b.v("i"), b.c("eight", 8)])
    ao = b.op("ao", "int.add.checked", [b.v("a"), delta]); bo = b.op("bo", "int.add.checked", [b.v("b"), delta])
    av = b.load("av", b.v("w"), ao); bv = b.load("bv", b.v("w"), bo)
    first = b.op("first", "int.add.wrap", [av, bv]); c0 = b.cmp("c0", "lt", first, av)
    value = b.op("value", "int.add.wrap", [first, b.v("carry")]); c1 = b.cmp("c1", "lt", value, first)
    carry_bool = b.boolean("carry_bool", "or", c0, c1)
    carry = b.select("next_carry", carry_bool, b.c("one", 1), b.c("zero", 0))
    b.store("write", b.v("w"), ao, value)
    nxt = b.op("next", "int.add.checked", [b.v("i"), b.c("increment", 1)])
    b.jump("loop", *args(b, ["w", "a", "b"]), nxt, carry)
    b = f.block("done", [("w", "mutbuf"), "carry"]); b.ret(b.v("carry"))
    return f


def decode_magnitude():
    """Store abs(I1074(word))<<extra into a pre-zeroed slot; extra is 0 or 1.

    Private caller proves word finite, magnitude <=2^508, extra<=1. The largest
    written index is below 26; only two limb stores are needed for 53 mantissa bits.
    """
    fields = [("w", "mutbuf"), "base", "word", "extra"]
    f = Function("ia64_decode_magnitude", fields, effects="write,trap")
    b = f.block("entry", fields)
    high = b.op("high", "int.shr.checked", [b.v("word"), b.c("fiftytwo", 52)])
    exponent = b.op("exponent", "bit.and", [high, b.c("mask_e", 2047)])
    fraction = b.op("fraction", "bit.and", [b.v("word"), b.c("mask_f", FRACTION)])
    sub = b.cmp("subnormal", "eq", exponent, b.c("zero", 0))
    b.branch(sub, ("position", [b.v("w"), b.v("base"), fraction, b.v("extra")]),
             ("normal", [b.v("w"), b.v("base"), fraction, exponent, b.v("extra")]))
    b = f.block("normal", [("w", "mutbuf"), "base", "fraction", "exponent", "extra"])
    mantissa = b.op("mantissa", "bit.or", [b.v("fraction"), b.c("hidden", 1 << 52)])
    shift0 = b.op("shift0", "int.sub.checked", [b.v("exponent"), b.c("one", 1)])
    shift = b.op("shift", "int.add.checked", [shift0, b.v("extra")])
    b.jump("position", b.v("w"), b.v("base"), mantissa, shift)
    b = f.block("position", [("w", "mutbuf"), "base", "mantissa", "shift"])
    whole = b.op("whole", "int.shr.checked", [b.v("shift"), b.c("six", 6)])
    bits = b.op("bits", "bit.and", [b.v("shift"), b.c("sixtythree", 63)])
    delta = b.op("delta", "int.mul.checked", [whole, b.c("eight", 8)])
    offset = b.op("offset", "int.add.checked", [b.v("base"), delta])
    factor = b.op("factor", "int.shl.checked", [b.c("one", 1), bits])
    low = b.op("low", "int.mul.wrap", [b.v("mantissa"), factor])
    b.store("low_word", b.v("w"), offset, low)
    aligned = b.cmp("aligned", "eq", bits, b.c("zero", 0))
    b.branch(aligned, ("done", [b.v("w")]), ("spill", [b.v("w"), offset, b.v("mantissa"), bits]))
    b = f.block("spill", [("w", "mutbuf"), "offset", "mantissa", "bits"])
    shift = b.op("complement", "int.sub.checked", [b.c("sixtyfour", 64), b.v("bits")])
    high = b.op("high", "int.shr.checked", [b.v("mantissa"), shift])
    offset = b.op("next_offset", "int.add.checked", [b.v("offset"), b.c("eight", 8)])
    b.store("high_word", b.v("w"), offset, high); b.jump("done", b.v("w"))
    b = f.block("done", [("w", "mutbuf")]); b.ret(b.c("ok", 0))
    return f


def quotient_low64():
    """Private right shift: full magnitude >> k fits 53 bits by caller's k."""
    fields = [("w", "mutbuf"), "base", "k"]
    f = Function("ia64_quotient_low64", fields, effects="read,trap")
    b = f.block("entry", fields)
    whole = b.op("whole", "int.shr.checked", [b.v("k"), b.c("six", 6)])
    bits = b.op("bits", "bit.and", [b.v("k"), b.c("sixtythree", 63)])
    delta = b.op("delta", "int.mul.checked", [whole, b.c("eight", 8)])
    offset = b.op("offset", "int.add.checked", [b.v("base"), delta])
    word = b.load("word", b.v("w"), offset)
    low = b.op("low", "int.shr.checked", [word, bits])
    aligned = b.cmp("aligned", "eq", bits, b.c("zero", 0))
    b.branch(aligned, ("done", [b.v("w"), low]), ("high", [b.v("w"), offset, bits, low]))
    b = f.block("high", [("w", "mutbuf"), "offset", "bits", "low"])
    offset = b.op("next_offset", "int.add.checked", [b.v("offset"), b.c("eight", 8)])
    word = b.load("word", b.v("w"), offset)
    shift = b.op("shift", "int.sub.checked", [b.c("sixtyfour", 64), b.v("bits")])
    factor = b.op("factor", "int.shl.checked", [b.c("one", 1), shift])
    high = b.op("high", "int.mul.wrap", [word, factor])
    joined = b.op("joined", "bit.or", [b.v("low"), high]); b.jump("done", b.v("w"), joined)
    b = f.block("done", [("w", "mutbuf"), "q"]); b.ret(b.v("q"))
    return f


def low_nonzero():
    """Read every complete low limb and every remaining low bit; return 0/1."""
    fields = [("w", "mutbuf"), "base", "k"]
    f = Function("ia64_low_nonzero", fields, effects="read,trap")
    b = f.block("entry", fields)
    whole = b.op("whole", "int.shr.checked", [b.v("k"), b.c("six", 6)])
    bits = b.op("bits", "bit.and", [b.v("k"), b.c("sixtythree", 63)])
    zero = b.c("zero", 0); b.jump("loop", b.v("w"), b.v("base"), whole, bits, zero, zero)
    state = [("w", "mutbuf"), "base", "whole", "bits", "i", "acc"]
    names = ["w", "base", "whole", "bits", "i", "acc"]
    b = f.block("loop", state); done = b.cmp("done", "eq", b.v("i"), b.v("whole"))
    b.branch(done, ("partial", args(b, ["w", "base", "whole", "bits", "acc"])), ("full_word", args(b, names)))
    b = f.block("full_word", state)
    delta = b.op("delta", "int.mul.checked", [b.v("i"), b.c("eight", 8)])
    offset = b.op("offset", "int.add.checked", [b.v("base"), delta])
    word = b.load("word", b.v("w"), offset); acc = b.op("acc_next", "bit.or", [b.v("acc"), word])
    nxt = b.op("next", "int.add.checked", [b.v("i"), b.c("one", 1)])
    b.jump("loop", *args(b, ["w", "base", "whole", "bits"]), nxt, acc)
    b = f.block("partial", [("w", "mutbuf"), "base", "whole", "bits", "acc"])
    delta = b.op("delta", "int.mul.checked", [b.v("whole"), b.c("eight", 8)])
    offset = b.op("offset", "int.add.checked", [b.v("base"), delta]); word = b.load("word", b.v("w"), offset)
    power = b.op("power", "int.shl.checked", [b.c("one", 1), b.v("bits")])
    mask = b.op("mask", "int.sub.checked", [power, b.c("unit", 1)])
    tail = b.op("tail", "bit.and", [word, mask]); merged = b.op("merged", "bit.or", [b.v("acc"), tail])
    nz = b.cmp("nonzero", "ne", merged, b.c("zero", 0))
    b.ret(b.select("result", nz, b.c("true_word", 1), b.c("false_word", 0)))
    return f
