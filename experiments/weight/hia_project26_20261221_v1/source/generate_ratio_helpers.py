"""Exact ratio-binade and 24-bit quotient source; no helper invocation here."""
from asm_builder import Function
from generate_limb_helpers import args
from layout import MAGNITUDE_BITS, WORK_N, WORK_D, WORK_T, WORK_U, WORK_R, INTERNAL_ERROR


def ratio_log2():
    fields = [("w", "mutbuf"), "nb", "db"]
    f = Function("ip26_ratio_log2_code", fields, effects="read,write,trap")
    b = f.block("entry", fields); bias = b.c("bias", MAGNITUDE_BITS)
    high = b.op("high", "int.add.checked", [b.v("nb"), bias]); base = b.op("base", "int.sub.checked", [high, b.v("db")])
    positive = b.cmp("positive", "ge", b.v("nb"), b.v("db"))
    b.branch(positive, ("positive", args(b, ["w", "nb", "db"]) + [base]), ("negative", args(b, ["w", "nb", "db"]) + [base]))
    for direction, source, left, right in [("positive", WORK_D, WORK_N, WORK_T), ("negative", WORK_N, WORK_T, WORK_D)]:
        b = f.block(direction, fields + ["base"])
        a, d = (b.v("nb"), b.v("db")) if direction == "positive" else (b.v("db"), b.v("nb"))
        k = b.op("k", "int.sub.checked", [a, d]); src, dst = b.c("src", source), b.c("dst", WORK_T)
        status = b.call("status", "ip26_shift_left", [b.v("w"), src, dst, k]); z = b.c("z", 0)
        ok = b.cmp("ok", "eq", status, z)
        b.branch(ok, (direction + "_compare", [b.v("w"), b.v("base")]), ("error", [b.v("w")]))
        b = f.block(direction + "_compare", [("w", "mutbuf"), "base"])
        a, d, z, one = b.c("a", left), b.c("d", right), b.c("z", 0), b.c("one", 1)
        relation = b.call("relation", "ip26_compare", [b.v("w"), a, d]); below = b.cmp("below", "eq", relation, z)
        lower = b.op("lower", "int.sub.checked", [b.v("base"), one]); b.ret(b.select("result", below, lower, b.v("base")))
    b = f.block("error", [("w", "mutbuf")]); b.ret(b.c("error", INTERNAL_ERROR))
    return f


def small_quotient():
    """Fixed slots: R dividend/remainder, U divisor, T shifted divisor."""
    f = Function("ip26_div24", [("w", "mutbuf")], effects="read,write,trap")
    b = f.block("entry", f.parameters); z, count = b.c("z", 0), b.c("count", 25)
    b.jump("loop", b.v("w"), z, count)
    state = [("w", "mutbuf"), "q", "left"]
    b = f.block("loop", state); z = b.c("z", 0); done = b.cmp("done", "eq", b.v("left"), z)
    b.branch(done, ("done", [b.v("w"), b.v("q")]), ("shift", args(b, ["w", "q", "left"])))
    b = f.block("shift", state); one, u, t, z = b.c("one", 1), b.c("u", WORK_U), b.c("t", WORK_T), b.c("z", 0)
    k = b.op("k", "int.sub.checked", [b.v("left"), one])
    status = b.call("status", "ip26_shift_left", [b.v("w"), u, t, k]); ok = b.cmp("ok", "eq", status, z)
    b.branch(ok, ("compare", [b.v("w"), b.v("q"), k]), ("error", [b.v("w")]))
    b = f.block("compare", [("w", "mutbuf"), "q", "k"])
    r, t, z = b.c("r", WORK_R), b.c("t", WORK_T), b.c("z", 0)
    relation = b.call("relation", "ip26_compare", [b.v("w"), r, t]); ge = b.cmp("ge", "ne", relation, z)
    b.branch(ge, ("take", args(b, ["w", "q", "k"])), ("loop", args(b, ["w", "q", "k"])))
    b = f.block("take", [("w", "mutbuf"), "q", "k"]); top = b.c("top", 24)
    overflow = b.cmp("overflow", "eq", b.v("k"), top)
    b.branch(overflow, ("error", [b.v("w")]), ("subtract", args(b, ["w", "q", "k"])))
    b = f.block("subtract", [("w", "mutbuf"), "q", "k"])
    r, t, z = b.c("r", WORK_R), b.c("t", WORK_T), b.c("z", 0)
    status = b.call("status", "ip26_subtract", [b.v("w"), r, t]); ok = b.cmp("ok", "eq", status, z)
    b.branch(ok, ("record", args(b, ["w", "q", "k"])), ("error", [b.v("w")]))
    b = f.block("record", [("w", "mutbuf"), "q", "k"]); one = b.c("one", 1)
    bit = b.op("bit", "int.shl.checked", [one, b.v("k")]); q = b.op("qnext", "bit.or", [b.v("q"), bit])
    b.jump("loop", b.v("w"), q, b.v("k"))
    b = f.block("done", [("w", "mutbuf"), "q"]); r, z, sticky_bit = b.c("r", WORK_R), b.c("z", 0), b.c("sticky_bit", 1 << 24)
    bits = b.call("bits", "ip26_bitlen_work", [b.v("w"), r]); nz = b.cmp("nz", "ne", bits, z)
    sticky = b.select("sticky", nz, sticky_bit, z); b.ret(b.op("packed", "bit.or", [b.v("q"), sticky]))
    b = f.block("error", [("w", "mutbuf")]); b.ret(b.c("error", INTERNAL_ERROR))
    return f
