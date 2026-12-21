"""Exact source-text reuse of two scalar helper generators qualified by the 52-case predecessor. No invocation at import."""
from asm_builder import Function


def bit_length():
    f = Function("ip_bitlen64", ["x"])
    b = f.block("entry", ["x"]); z = b.c("z", 0)
    b.jump("loop", b.v("x"), z)
    b = f.block("loop", ["x", "n"]); z = b.c("z", 0)
    done = b.cmp("done", "eq", b.v("x"), z)
    b.branch(done, ("done", [b.v("n")]), ("step", [b.v("x"), b.v("n")]))
    b = f.block("step", ["x", "n"]); one = b.c("one", 1)
    x = b.op("next_x", "int.shr.checked", (b.v("x"), one))
    n = b.op("next_n", "int.add.checked", (b.v("n"), one))
    b.jump("loop", x, n)
    b = f.block("done", ["n"]); b.ret(b.v("n"))
    return f


def pack_grid():
    f = Function("ip_pack_positive_grid", ["q", "g"])
    b = f.block("entry", f.parameters)
    maxq, maxg = b.c("maxq", 1 << 24), b.c("maxg", 253)
    qok = b.cmp("qok", "le", b.v("q"), maxq); gok = b.cmp("gok", "le", b.v("g"), maxg)
    ok = b.boolean("ok", "and", qok, gok)
    b.branch(ok, ("classify", [b.v("q"), b.v("g")]), ("error", []))
    b = f.block("error", []); b.ret(b.c("code", 0x8300000000000000))
    b = f.block("classify", ["q", "g"]); minimum = b.c("minimum", 1 << 23)
    subnormal = b.cmp("subnormal", "lt", b.v("q"), minimum)
    b.branch(subnormal, ("subnormal", [b.v("q"), b.v("g")]), ("normal", [b.v("q"), b.v("g")]))
    b = f.block("subnormal", ["q", "g"]); z = b.c("z", 0)
    qzero, gzero = b.cmp("qzero", "eq", b.v("q"), z), b.cmp("gzero", "eq", b.v("g"), z)
    ok = b.boolean("ok", "or", qzero, gzero)
    b.branch(ok, ("return_word", [b.v("q")]), ("error", []))
    b = f.block("normal", ["q", "g"]); maxq, one = b.c("maxq", 1 << 24), b.c("one", 1)
    carry = b.cmp("carry", "eq", b.v("q"), maxq)
    half = b.op("half", "int.shr.checked", (b.v("q"), one)); nextg = b.op("nextg", "int.add.checked", (b.v("g"), one))
    q = b.select("qchosen", carry, half, b.v("q")); g = b.select("gchosen", carry, nextg, b.v("g"))
    maxg = b.c("maxg", 253); ok = b.cmp("ok", "le", g, maxg)
    b.branch(ok, ("encode", [q, g]), ("error", []))
    b = f.block("encode", ["q", "g"])
    one, twenty3, minimum = b.c("one", 1), b.c("twenty3", 23), b.c("minimum", 1 << 23)
    exponent = b.op("exponent", "int.add.checked", (b.v("g"), one))
    high = b.op("high", "int.shl.checked", (exponent, twenty3))
    frac = b.op("frac", "int.sub.checked", (b.v("q"), minimum))
    b.ret(b.op("word", "bit.or", (high, frac)))
    b = f.block("return_word", ["word"]); b.ret(b.v("word"))
    return f
