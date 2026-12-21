"""Author explicit primitive HIA text. This file does not import the HIA runtime.

Running main writes source only: no Core verification, interpreter, compiler,
reference evaluation, native call, data input, or model is executed.
"""
from pathlib import Path
import json


class Block:
    def __init__(self, function, name, parameters):
        self.function, self.name = function, name
        self.parameters = [(self.v(p), "u64") for p in parameters]
        self.lines = []

    def v(self, name):
        return self.name + "_" + name

    def op(self, name, opcode, args=(), typ="u64", attrs=None):
        result = self.v(name)
        tail = " " + json.dumps(attrs, separators=(",", ":")) if attrs else ""
        self.lines.append("  " + result + ":" + typ + " = " + opcode +
                          "(" + ",".join(args) + ")" + tail)
        return result

    def c(self, name, value):
        return self.op(name, "const", attrs={"value": value})

    def cmp(self, name, kind, left, right):
        return self.op(name, "compare." + kind, (left, right), "bool")

    def boolean(self, name, kind, left, right):
        return self.op(name, "bool." + kind, (left, right), "bool")

    def select(self, name, condition, left, right):
        return self.op(name, "select", (condition, left, right))

    def call(self, name, function, args):
        return self.op(name, "call", args, attrs={"function": function})

    def jump(self, target, *args):
        self.lines.append("  jump " + target + "(" + ",".join(args) + ")")

    def branch(self, condition, yes, no):
        def arm(pair):
            return pair[0] + "(" + ",".join(pair[1]) + ")"
        self.lines.append("  branch " + condition + " " + arm(yes) + " " + arm(no))

    def ret(self, value):
        self.lines.append("  ret(" + value + ")")


class Function:
    def __init__(self, name, parameters):
        self.name, self.parameters, self.blocks = name, parameters, []

    def block(self, name, parameters):
        block = Block(self, name, parameters)
        self.blocks.append(block)
        return block

    def render(self):
        params = ",".join("entry_" + p + ":u64" for p in self.parameters)
        lines = ["fn " + self.name + "(" + params + ") -> (u64) effects(trap) entry(entry)"]
        for b in self.blocks:
            lines.append("block " + b.name + "(" + ",".join(n + ":" + t for n, t in b.parameters) + ")")
            lines.extend(b.lines)
        return "\n".join(lines + ["end"])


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


def small_quotient():
    """Two-limb restoring division; first test bit24, then bits23..0."""
    f = Function("wsp_div24_u128", ["nh", "nl", "dh", "dl"])
    b = f.block("entry", f.parameters); z = b.c("z", 0)
    d = b.op("d_or", "bit.or", (b.v("dh"), b.v("dl")))
    dz = b.cmp("d_zero", "eq", d, z); count = b.c("count", 25)
    b.branch(dz, ("zero_denominator", []),
             ("loop", [b.v("nh"), b.v("nl"), b.v("dh"), b.v("dl"), z, count]))
    b = f.block("zero_denominator", []); b.ret(b.c("error", 0x8100000000000000))
    b = f.block("quotient_overflow", []); b.ret(b.c("error", 0x8200000000000000))
    b = f.block("loop", ["rh", "rl", "dh", "dl", "q", "left"]); z = b.c("z", 0)
    done = b.cmp("done", "eq", b.v("left"), z)
    vals = [b.v(x) for x in ("rh", "rl", "dh", "dl", "q", "left")]
    b.branch(done, ("done", [b.v("rh"), b.v("rl"), b.v("q")]), ("position", vals))
    b = f.block("position", ["rh", "rl", "dh", "dl", "q", "left"])
    one, z = b.c("one", 1), b.c("z", 0)
    k = b.op("k", "int.sub.checked", (b.v("left"), one)); zero = b.cmp("zero", "eq", k, z)
    vals = [b.v(x) for x in ("rh", "rl", "dh", "dl", "q")] + [k]
    b.branch(zero, ("compare", vals + [b.v("dh"), b.v("dl")]), ("shift", vals))
    b = f.block("shift", ["rh", "rl", "dh", "dl", "q", "k"])
    sixtyfour, one, z = b.c("sixtyfour", 64), b.c("one", 1), b.c("z", 0)
    complement = b.op("complement", "int.sub.checked", (sixtyfour, b.v("k")))
    high_discard = b.op("discard", "int.shr.checked", (b.v("dh"), complement))
    overflow = b.cmp("overflow", "ne", high_discard, z)
    factor = b.op("factor", "int.shl.checked", (one, b.v("k")))
    low = b.op("low", "int.mul.wrap", (b.v("dl"), factor))
    upper = b.op("upper", "int.mul.wrap", (b.v("dh"), factor))
    carry = b.op("carry", "int.shr.checked", (b.v("dl"), complement))
    high = b.op("high", "bit.or", (upper, carry))
    vals = [b.v(x) for x in ("rh", "rl", "dh", "dl", "q", "k")]
    b.branch(overflow, ("loop", vals), ("compare", vals + [high, low]))
    b = f.block("compare", ["rh", "rl", "dh", "dl", "q", "k", "th", "tl"])
    hg = b.cmp("hg", "gt", b.v("rh"), b.v("th")); he = b.cmp("he", "eq", b.v("rh"), b.v("th"))
    le = b.cmp("le", "ge", b.v("rl"), b.v("tl")); same_ge = b.boolean("same_ge", "and", he, le)
    ge = b.boolean("ge", "or", hg, same_ge)
    vals = [b.v(x) for x in ("rh", "rl", "dh", "dl", "q", "k")]
    b.branch(ge, ("take", vals + [b.v("th"), b.v("tl")]), ("loop", vals))
    b = f.block("take", ["rh", "rl", "dh", "dl", "q", "k", "th", "tl"])
    top = b.c("top", 24); too_large = b.cmp("too_large", "eq", b.v("k"), top)
    b.branch(too_large, ("quotient_overflow", []),
             ("subtract", [b.v(x) for x in ("rh", "rl", "dh", "dl", "q", "k", "th", "tl")]))
    b = f.block("subtract", ["rh", "rl", "dh", "dl", "q", "k", "th", "tl"])
    one, z = b.c("one", 1), b.c("z", 0)
    borrow = b.cmp("borrow", "lt", b.v("rl"), b.v("tl")); borrow_word = b.select("borrow_word", borrow, one, z)
    low = b.op("low", "int.sub.wrap", (b.v("rl"), b.v("tl")))
    high0 = b.op("high0", "int.sub.wrap", (b.v("rh"), b.v("th")))
    high = b.op("high", "int.sub.wrap", (high0, borrow_word))
    bit = b.op("bit", "int.shl.checked", (one, b.v("k")))
    q = b.op("next_q", "bit.or", (b.v("q"), bit))
    b.jump("loop", high, low, b.v("dh"), b.v("dl"), q, b.v("k"))
    b = f.block("done", ["rh", "rl", "q"]); z, sticky_bit = b.c("z", 0), b.c("sticky_bit", 1 << 24)
    rem = b.op("rem", "bit.or", (b.v("rh"), b.v("rl")))
    nz = b.cmp("nonzero", "ne", rem, z); sticky = b.select("sticky", nz, sticky_bit, z)
    b.ret(b.op("packed", "bit.or", (b.v("q"), sticky)))
    return f


def ratio_log2():
    """Positive u64 ratio; return floor(log2(N/D))+64 in [0,127]."""
    f = Function("ip_ratio_log2_code", ["n", "d"])
    b = f.block("entry", f.parameters)
    nb = b.call("nb", "ip_bitlen64", [b.v("n")]); db = b.call("db", "ip_bitlen64", [b.v("d")])
    bias = b.c("bias", 64); plus = b.op("plus", "int.add.checked", (nb, bias))
    base = b.op("base", "int.sub.checked", (plus, db)); nonnegative = b.cmp("nonnegative", "ge", nb, db)
    b.branch(nonnegative, ("positive", [b.v("n"), b.v("d"), nb, db, base]),
             ("negative", [b.v("n"), b.v("d"), nb, db, base]))
    b = f.block("positive", ["n", "d", "nb", "db", "base"])
    k = b.op("k", "int.sub.checked", (b.v("nb"), b.v("db")))
    scaled = b.op("scaled", "int.shl.checked", (b.v("d"), k))
    below = b.cmp("below", "lt", b.v("n"), scaled)
    one = b.c("one", 1); less = b.op("less", "int.sub.checked", (b.v("base"), one))
    b.ret(b.select("answer", below, less, b.v("base")))
    b = f.block("negative", ["n", "d", "nb", "db", "base"])
    k = b.op("k", "int.sub.checked", (b.v("db"), b.v("nb")))
    scaled = b.op("scaled", "int.shl.checked", (b.v("n"), k))
    below = b.cmp("below", "lt", scaled, b.v("d"))
    one = b.c("one", 1); less = b.op("less", "int.sub.checked", (b.v("base"), one))
    b.ret(b.select("answer", below, less, b.v("base")))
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


def ceil_rank():
    """Checked caller passes N>0 or zero, D>0, scale_code<=1024 and bit flags."""
    f = Function("ip_ceil_rank64", ["n", "d", "scale", "negative", "closed"])
    b = f.block("entry", f.parameters); z = b.c("z", 0)
    zero = b.cmp("zero", "eq", b.v("n"), z)
    b.branch(zero, ("zero", [b.v("closed")]), ("classify", [b.v(x) for x in f.parameters]))
    b = f.block("zero", ["closed"]); z, k, one = b.c("z", 0), b.c("k", 0x7f7fffff), b.c("one", 1)
    strict = b.cmp("strict", "eq", b.v("closed"), z); extra = b.select("extra", strict, one, z)
    b.ret(b.op("rank", "int.add.checked", (k, extra)))
    b = f.block("classify", f.parameters)
    ratio = b.call("ratio", "ip_ratio_log2_code", [b.v("n"), b.v("d")])
    code = b.op("code", "int.add.checked", (ratio, b.v("scale"))); minimum = b.c("minimum", 427)
    tiny = b.cmp("tiny", "lt", code, minimum)
    b.branch(tiny, ("tiny", [b.v("negative")]), ("range", [b.v(x) for x in f.parameters] + [code]))
    b = f.block("tiny", ["negative"]); z, k, kp1 = b.c("z", 0), b.c("k", 0x7f7fffff), b.c("kp1", 0x7f800000)
    neg = b.cmp("neg", "ne", b.v("negative"), z); b.ret(b.select("rank", neg, k, kp1))
    b = f.block("outside", ["negative"]); z, past = b.c("z", 0), b.c("past", 0xfeffffff)
    neg = b.cmp("neg", "ne", b.v("negative"), z); b.ret(b.select("rank", neg, z, past))
    b = f.block("range", f.parameters + ["code"]); maximum = b.c("maximum", 703)
    above = b.cmp("above", "gt", b.v("code"), maximum)
    b.branch(above, ("outside", [b.v("negative")]), ("grid", [b.v(x) for x in f.parameters + ["code"]]))
    b = f.block("grid", f.parameters + ["code"])
    zero, normal, shiftbias = b.c("zero", 0), b.c("normal", 450), b.c("shiftbias", 363)
    is_normal = b.cmp("normal_or_equal", "ge", b.v("code"), normal)
    rawg = b.op("rawg", "int.sub.wrap", (b.v("code"), normal)); g = b.select("g", is_normal, rawg, zero)
    pivot = b.op("pivot", "int.add.checked", (g, shiftbias)); positive = b.cmp("positive", "ge", b.v("scale"), pivot)
    args = [b.v("n"), b.v("d"), b.v("negative"), b.v("closed"), g, b.v("code"), b.v("scale"), pivot]
    b.branch(positive, ("shift_n", args), ("shift_d", args))
    fields = ["n", "d", "negative", "closed", "g", "code", "scale", "pivot"]
    b = f.block("shift_n", fields); z, sixtyfour = b.c("z", 0), b.c("sixtyfour", 64)
    s = b.op("s", "int.sub.checked", (b.v("scale"), b.v("pivot"))); zero = b.cmp("zero", "eq", s, z)
    fixed = [b.v(x) for x in ("negative", "closed", "g", "code")]
    b.branch(zero, ("divide", [z, b.v("n"), z, b.v("d")] + fixed),
             ("shift_n_nonzero", [b.v("n"), b.v("d"), s] + fixed))
    b = f.block("shift_n_nonzero", ["n", "d", "s", "negative", "closed", "g", "code"])
    sixtyfour = b.c("sixtyfour", 64); large = b.cmp("large", "ge", b.v("s"), sixtyfour)
    args = [b.v(x) for x in ("n", "d", "s", "negative", "closed", "g", "code")]
    b.branch(large, ("shift_n_high", args), ("shift_n_low", args))
    b = f.block("shift_n_high", ["n", "d", "s", "negative", "closed", "g", "code"])
    sixtyfour, z = b.c("sixtyfour", 64), b.c("z", 0)
    shift = b.op("shift", "int.sub.checked", (b.v("s"), sixtyfour))
    high = b.op("high", "int.shl.checked", (b.v("n"), shift))
    b.jump("divide", high, z, z, b.v("d"), *[b.v(x) for x in ("negative", "closed", "g", "code")])
    b = f.block("shift_n_low", ["n", "d", "s", "negative", "closed", "g", "code"])
    sixtyfour, one, z = b.c("sixtyfour", 64), b.c("one", 1), b.c("z", 0)
    complement = b.op("complement", "int.sub.checked", (sixtyfour, b.v("s")))
    high = b.op("high", "int.shr.checked", (b.v("n"), complement))
    factor = b.op("factor", "int.shl.checked", (one, b.v("s")))
    low = b.op("low", "int.mul.wrap", (b.v("n"), factor))
    b.jump("divide", high, low, z, b.v("d"), *[b.v(x) for x in ("negative", "closed", "g", "code")])
    b = f.block("shift_d", fields); sixtyfour, one, z = b.c("sixtyfour", 64), b.c("one", 1), b.c("z", 0)
    s = b.op("s", "int.sub.checked", (b.v("pivot"), b.v("scale")))
    complement = b.op("complement", "int.sub.checked", (sixtyfour, s))
    high = b.op("high", "int.shr.checked", (b.v("d"), complement))
    factor = b.op("factor", "int.shl.checked", (one, s)); low = b.op("low", "int.mul.wrap", (b.v("d"), factor))
    b.jump("divide", z, b.v("n"), high, low, *[b.v(x) for x in ("negative", "closed", "g", "code")])
    b = f.block("divide", ["nh", "nl", "dh", "dl", "negative", "closed", "g", "code"])
    packed = b.call("packed", "wsp_div24_u128", [b.v(x) for x in ("nh", "nl", "dh", "dl")])
    flag, z = b.c("flag", 1 << 63), b.c("z", 0); status = b.op("status", "bit.and", (packed, flag))
    failed = b.cmp("failed", "ne", status, z)
    b.branch(failed, ("error", []), ("unpack", [packed] + [b.v(x) for x in ("negative", "closed", "g", "code")]))
    b = f.block("error", []); b.ret(b.c("code", 0x8300000000000000))
    b = f.block("unpack", ["packed", "negative", "closed", "g", "code"])
    qmask, remmask, top, z = b.c("qmask", 0xffffff), b.c("remmask", 1 << 24), b.c("top", 703), b.c("z", 0)
    q = b.op("q", "bit.and", (b.v("packed"), qmask)); rem = b.op("rem", "bit.and", (b.v("packed"), remmask))
    last_binade = b.cmp("last_binade", "eq", b.v("code"), top)
    last_q = b.cmp("last_q", "eq", q, qmask); nz = b.cmp("nz", "ne", rem, z)
    last = b.boolean("last", "and", last_binade, last_q); above = b.boolean("above", "and", last, nz)
    b.branch(above, ("outside", [b.v("negative")]),
             ("choose", [q, rem, b.v("negative"), b.v("closed"), b.v("g")]))
    b = f.block("choose", ["q", "rem", "negative", "closed", "g"])
    z, one = b.c("z", 0), b.c("one", 1)
    nz = b.cmp("nz", "ne", b.v("rem"), z); sticky = b.select("sticky", nz, one, z)
    upper = b.op("upper", "int.add.checked", (b.v("q"), sticky)); neg = b.cmp("neg", "ne", b.v("negative"), z)
    selected = b.select("selected", neg, b.v("q"), upper)
    word = b.call("word", "ip_pack_positive_grid", [selected, b.v("g")])
    flag = b.c("flag", 1 << 63); status = b.op("status", "bit.and", (word, flag)); failed = b.cmp("failed", "ne", status, z)
    b.branch(failed, ("error", []), ("rank", [word, b.v("rem"), b.v("negative"), b.v("closed")]))
    b = f.block("rank", ["word", "rem", "negative", "closed"])
    k, z, one = b.c("k", 0x7f7fffff), b.c("z", 0), b.c("one", 1)
    neg = b.cmp("neg", "ne", b.v("negative"), z)
    lower = b.op("lower", "int.sub.checked", (k, b.v("word"))); upper = b.op("upper", "int.add.checked", (k, b.v("word")))
    rank = b.select("rank", neg, lower, upper)
    exact = b.cmp("exact", "eq", b.v("rem"), z); strict = b.cmp("strict", "eq", b.v("closed"), z)
    increase = b.boolean("increase", "and", exact, strict); increment = b.select("increment", increase, one, z)
    b.ret(b.op("answer", "int.add.checked", (rank, increment)))
    return f


def project():
    f = Function("wsp_f32_project64", ["magnitude", "denominator", "control", "lo", "hi"])
    b = f.block("entry", f.parameters); z = b.c("z", 0)
    dz = b.cmp("dz", "eq", b.v("denominator"), z)
    b.branch(dz, ("den_error", []), ("control_check", [b.v(x) for x in f.parameters]))
    for block, code in [("den_error", 1), ("control_error", 2), ("domain_error", 3), ("internal_error", 4)]:
        b = f.block(block, []); b.ret(b.c("result", (0xffffffff << 32) | code))
    b = f.block("control_check", f.parameters)
    mask, limit, maxcontrol = b.c("mask", 2047), b.c("limit", 1024), b.c("maxcontrol", 16383)
    scale = b.op("scale", "bit.and", (b.v("control"), mask))
    reserved_ok = b.cmp("reserved_ok", "le", b.v("control"), maxcontrol); scale_ok = b.cmp("scale_ok", "le", scale, limit)
    ok = b.boolean("ok", "and", reserved_ok, scale_ok)
    b.branch(ok, ("domain_check", [b.v(x) for x in f.parameters] + [scale]), ("control_error", []))
    b = f.block("domain_check", f.parameters + ["scale"]); maximum = b.c("maximum", 0xfefffffe)
    order = b.cmp("order", "le", b.v("lo"), b.v("hi")); finite = b.cmp("finite", "le", b.v("hi"), maximum)
    ok = b.boolean("ok", "and", order, finite)
    b.branch(ok, ("calculate", [b.v(x) for x in f.parameters + ["scale"]]), ("domain_error", []))
    b = f.block("calculate", f.parameters + ["scale"])
    one, sh11, sh12, sh13 = b.c("one", 1), b.c("sh11", 11), b.c("sh12", 12), b.c("sh13", 13)
    negative0 = b.op("negative0", "int.shr.checked", (b.v("control"), sh11)); negative = b.op("negative", "bit.and", (negative0, one))
    closed0 = b.op("closed0", "int.shr.checked", (b.v("control"), sh12)); closed = b.op("closed", "bit.and", (closed0, one))
    direction0 = b.op("direction0", "int.shr.checked", (b.v("control"), sh13)); direction = b.op("direction", "bit.and", (direction0, one))
    reflected = b.op("reflected", "bit.xor", (negative, direction))
    rank = b.call("rank", "ip_ceil_rank64", [b.v("magnitude"), b.v("denominator"), b.v("scale"), reflected, closed])
    flag, z = b.c("flag", 1 << 63), b.c("z", 0); status = b.op("status", "bit.and", (rank, flag)); failed = b.cmp("failed", "ne", status, z)
    b.branch(failed, ("internal_error", []), ("direction", [rank, direction, b.v("lo"), b.v("hi")]))
    b = f.block("direction", ["rank", "direction", "lo", "hi"]); z = b.c("z", 0)
    le = b.cmp("le", "ne", b.v("direction"), z)
    b.branch(le, ("le", [b.v("rank"), b.v("lo"), b.v("hi")]), ("ge", [b.v("rank"), b.v("lo"), b.v("hi")]))
    b = f.block("ge", ["rank", "lo", "hi"])
    empty = b.cmp("empty", "gt", b.v("rank"), b.v("hi")); stronger = b.cmp("stronger", "gt", b.v("rank"), b.v("lo"))
    lower = b.select("lower", stronger, b.v("rank"), b.v("lo"))
    b.branch(empty, ("empty", []), ("pack", [lower, b.v("hi")]))
    b = f.block("le", ["rank", "lo", "hi"]); maximum = b.c("maximum", 0xfefffffe)
    absent = b.cmp("absent", "gt", b.v("rank"), maximum)
    b.branch(absent, ("empty", []), ("le_bound", [b.v("rank"), b.v("lo"), b.v("hi")]))
    b = f.block("le_bound", ["rank", "lo", "hi"]); maximum = b.c("maximum", 0xfefffffe)
    upper = b.op("upper", "int.sub.checked", (maximum, b.v("rank")))
    empty = b.cmp("empty", "lt", upper, b.v("lo")); stronger = b.cmp("stronger", "lt", upper, b.v("hi"))
    selected = b.select("selected", stronger, upper, b.v("hi"))
    b.branch(empty, ("empty", []), ("pack", [b.v("lo"), selected]))
    b = f.block("empty", []); b.ret(b.c("empty", 1))
    b = f.block("pack", ["lo", "hi"]); shift = b.c("shift", 32)
    high = b.op("high", "int.shl.checked", (b.v("hi"), shift))
    b.ret(b.op("interval", "bit.or", (high, b.v("lo"))))
    return f


def source_text():
    functions = [bit_length(), small_quotient(), ratio_log2(), pack_grid(), ceil_rank(), project()]
    header = "hia-asm.v1 hepta.hia.program.v8 wsp_integer_projection_v1\nexports(wsp_div24_u128,wsp_f32_project64)"
    return header + "\n" + "\n".join(f.render() for f in functions) + "\n"


if __name__ == "__main__":
    destination = Path(__file__).with_name("integer_projection.hepta")
    with destination.open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(source_text())
