"""Text-only fixed 26-limb helpers. Private bases name 208-byte slots."""
from asm_builder import Function
from layout import LIMBS, MAGNITUDE_BITS


def args(b, names):
    return [b.v(x) for x in names]


def bitlen_function(name, loan_name, loan_type):
    fields = [(loan_name, loan_type), "base"]
    f = Function(name, fields, effects="read,trap")
    b = f.block("entry", fields); count = b.c("count", LIMBS)
    b.jump("loop", b.v(loan_name), b.v("base"), count)
    b = f.block("loop", fields + ["left"]); z = b.c("z", 0)
    done = b.cmp("done", "eq", b.v("left"), z)
    b.branch(done, ("zero", [b.v(loan_name)]), ("read", args(b, [loan_name, "base", "left"])))
    b = f.block("read", fields + ["left"]); one, eight = b.c("one", 1), b.c("eight", 8)
    i = b.op("i", "int.sub.checked", [b.v("left"), one])
    delta = b.op("delta", "int.mul.checked", [i, eight])
    off = b.op("off", "int.add.checked", [b.v("base"), delta])
    word = b.load("word", b.v(loan_name), off); z = b.c("z", 0)
    zero = b.cmp("iszero", "eq", word, z)
    b.branch(zero, ("loop", [b.v(loan_name), b.v("base"), i]), ("found", [b.v(loan_name), i, word]))
    b = f.block("found", [(loan_name, loan_type), "i", "word"])
    bits = b.call("bits", "ip_bitlen64", [b.v("word")]); sixtyfour = b.c("sixtyfour", 64)
    high = b.op("high", "int.mul.checked", [b.v("i"), sixtyfour])
    b.ret(b.op("length", "int.add.checked", [high, bits]))
    b = f.block("zero", [(loan_name, loan_type)]); b.ret(b.c("z", 0))
    return f


def compare():
    fields = [("w", "mutbuf"), "a", "b"]
    f = Function("ip26_compare", fields, effects="read,trap")
    b = f.block("entry", fields); n = b.c("n", LIMBS)
    b.jump("loop", b.v("w"), b.v("a"), b.v("b"), n)
    b = f.block("loop", fields + ["left"]); z = b.c("z", 0)
    done = b.cmp("done", "eq", b.v("left"), z)
    b.branch(done, ("equal", [b.v("w")]), ("read", args(b, ["w", "a", "b", "left"])))
    b = f.block("read", fields + ["left"]); one, eight = b.c("one", 1), b.c("eight", 8)
    i = b.op("i", "int.sub.checked", [b.v("left"), one]); d = b.op("d", "int.mul.checked", [i, eight])
    ao = b.op("ao", "int.add.checked", [b.v("a"), d]); bo = b.op("bo", "int.add.checked", [b.v("b"), d])
    av, bv = b.load("av", b.v("w"), ao), b.load("bv", b.v("w"), bo)
    eq = b.cmp("eq", "eq", av, bv)
    b.branch(eq, ("loop", [b.v("w"), b.v("a"), b.v("b"), i]), ("different", [b.v("w"), av, bv]))
    b = f.block("different", [("w", "mutbuf"), "av", "bv"])
    greater = b.cmp("greater", "gt", b.v("av"), b.v("bv")); z, two = b.c("z", 0), b.c("two", 2)
    b.ret(b.select("result", greater, two, z))
    b = f.block("equal", [("w", "mutbuf")]); b.ret(b.c("one", 1))
    return f


def shift():
    fields = [("w", "mutbuf"), "src", "dst", "k"]
    f = Function("ip26_shift_left", fields, effects="read,write,trap")
    b = f.block("entry", fields); limit = b.c("limit", MAGNITUDE_BITS)
    within = b.cmp("within", "le", b.v("k"), limit); separate = b.cmp("separate", "ne", b.v("src"), b.v("dst"))
    ok = b.boolean("ok", "and", within, separate)
    b.branch(ok, ("capacity", args(b, ["w", "src", "dst", "k"])), ("error", [b.v("w")]))
    b = f.block("capacity", fields)
    length = b.call("length", "ip26_bitlen_work", [b.v("w"), b.v("src")])
    size = b.op("size", "int.add.checked", [length, b.v("k")]); limit, z = b.c("limit", MAGNITUDE_BITS), b.c("z", 0)
    within = b.cmp("within", "le", size, limit); zero = b.cmp("zero", "eq", length, z)
    ok = b.boolean("ok", "or", within, zero)
    b.branch(ok, ("setup", args(b, ["w", "src", "dst", "k"])), ("error", [b.v("w")]))
    b = f.block("setup", fields); six, mask, z = b.c("six", 6), b.c("mask", 63), b.c("z", 0)
    whole = b.op("whole", "int.shr.checked", [b.v("k"), six]); bits = b.op("bits", "bit.and", [b.v("k"), mask])
    b.jump("loop", b.v("w"), b.v("src"), b.v("dst"), whole, bits, z)
    state = [("w", "mutbuf"), "src", "dst", "whole", "bits", "i"]
    b = f.block("loop", state); n = b.c("n", LIMBS)
    done = b.cmp("done", "eq", b.v("i"), n)
    b.branch(done, ("done", [b.v("w")]), ("select", args(b, ["w", "src", "dst", "whole", "bits", "i"])))
    b = f.block("select", state); before = b.cmp("before", "lt", b.v("i"), b.v("whole")); z = b.c("z", 0)
    b.branch(before, ("store", args(b, ["w", "src", "dst", "whole", "bits", "i"]) + [z]),
             ("load", args(b, ["w", "src", "dst", "whole", "bits", "i"])))
    b = f.block("load", state); j = b.op("j", "int.sub.checked", [b.v("i"), b.v("whole")]); eight = b.c("eight", 8)
    d = b.op("d", "int.mul.checked", [j, eight]); off = b.op("off", "int.add.checked", [b.v("src"), d])
    word = b.load("word", b.v("w"), off); z = b.c("z", 0); aligned = b.cmp("aligned", "eq", b.v("bits"), z)
    b.branch(aligned, ("store", args(b, ["w", "src", "dst", "whole", "bits", "i"]) + [word]),
             ("low", args(b, ["w", "src", "dst", "whole", "bits", "i"]) + [j, word]))
    b = f.block("low", state + ["j", "word"]); one, z = b.c("one", 1), b.c("z", 0)
    factor = b.op("factor", "int.shl.checked", [one, b.v("bits")]); low = b.op("low", "int.mul.wrap", [b.v("word"), factor])
    first = b.cmp("first", "eq", b.v("j"), z)
    b.branch(first, ("store", args(b, ["w", "src", "dst", "whole", "bits", "i"]) + [low]),
             ("carry", args(b, ["w", "src", "dst", "whole", "bits", "i"]) + [b.v("j"), low]))
    b = f.block("carry", state + ["j", "low"]); one, eight, sixtyfour = b.c("one", 1), b.c("eight", 8), b.c("sixtyfour", 64)
    prev = b.op("prev", "int.sub.checked", [b.v("j"), one]); d = b.op("d", "int.mul.checked", [prev, eight])
    off = b.op("off", "int.add.checked", [b.v("src"), d]); word = b.load("word", b.v("w"), off)
    complement = b.op("complement", "int.sub.checked", [sixtyfour, b.v("bits")]); high = b.op("high", "int.shr.checked", [word, complement])
    combined = b.op("combined", "bit.or", [b.v("low"), high])
    b.jump("store", *args(b, ["w", "src", "dst", "whole", "bits", "i"]), combined)
    b = f.block("store", state + ["word"]); eight, one = b.c("eight", 8), b.c("one", 1)
    d = b.op("d", "int.mul.checked", [b.v("i"), eight]); off = b.op("off", "int.add.checked", [b.v("dst"), d])
    b.store("write", b.v("w"), off, b.v("word")); ni = b.op("ni", "int.add.checked", [b.v("i"), one])
    b.jump("loop", *args(b, ["w", "src", "dst", "whole", "bits"]), ni)
    b = f.block("done", [("w", "mutbuf")]); b.ret(b.c("z", 0))
    b = f.block("error", [("w", "mutbuf")]); b.ret(b.c("one", 1))
    return f


def subtract():
    """a -= b, low to high; return final borrow. Callers require a >= b."""
    fields = [("w", "mutbuf"), "a", "b"]
    f = Function("ip26_subtract", fields, effects="read,write,trap")
    b = f.block("entry", fields); z = b.c("z", 0)
    b.jump("loop", *args(b, ["w", "a", "b"]), z, z)
    state = fields + ["i", "borrow"]
    b = f.block("loop", state); n = b.c("n", LIMBS); done = b.cmp("done", "eq", b.v("i"), n)
    b.branch(done, ("done", [b.v("w"), b.v("borrow")]), ("word", args(b, ["w", "a", "b", "i", "borrow"])))
    b = f.block("word", state); eight, one, z = b.c("eight", 8), b.c("one", 1), b.c("z", 0)
    d = b.op("d", "int.mul.checked", [b.v("i"), eight]); ao = b.op("ao", "int.add.checked", [b.v("a"), d]); bo = b.op("bo", "int.add.checked", [b.v("b"), d])
    av, bv = b.load("av", b.v("w"), ao), b.load("bv", b.v("w"), bo)
    first = b.op("first", "int.sub.wrap", [av, bv]); bo0 = b.cmp("bo0", "lt", av, bv)
    value = b.op("value", "int.sub.wrap", [first, b.v("borrow")]); bo1 = b.cmp("bo1", "lt", first, b.v("borrow"))
    borrow = b.boolean("borrowed", "or", bo0, bo1); nw = b.select("nw", borrow, one, z)
    b.store("write", b.v("w"), ao, value); ni = b.op("ni", "int.add.checked", [b.v("i"), one])
    b.jump("loop", *args(b, ["w", "a", "b"]), ni, nw)
    b = f.block("done", [("w", "mutbuf"), "borrow"]); b.ret(b.v("borrow"))
    return f
