"""SOURCE_ONLY HIA: exact dyadic cut -> the already qualified H26 wire.

No source generator, reference, compiler, ELF or input decoder is invoked here.
The entry uses only integer/Boolean/buffer operations. The five private slots
retain the full midpoint terms, optional bias term, signed N magnitude and D.
"""
from asm_builder import Function
from safe_ops import block
from layout import *

LOANS = [("input", "readbuf"), ("output", "mutbuf"), ("w", "mutbuf")]
LN = ["input", "output", "w"]

def signed_difference():
    """N = signed(M) - signed(C); return N sign, or 2 on carry/borrow."""
    fields = [("w", "mutbuf"), "msign", "cword"]
    f = Function("mc26_signed_difference", fields, effects="read,write,trap")
    b = block(f, "entry", fields)
    csign = b.op("int.shr.checked", b.v("cword"), b.c(63))
    same = b.cmp("eq", b.v("msign"), csign)
    keep = [b.v("w"), b.v("msign")]
    b.branch(same, ("choose", keep), ("add", keep))
    reduced = [("w", "mutbuf"), "msign"]
    b = block(f, "add", reduced)
    b.call("ia64_copy", b.v("w"), b.c(WORK_M), b.c(WORK_N))
    carry = b.call("ia64_add_magnitude", b.v("w"), b.c(WORK_N), b.c(WORK_C))
    b.ret(b.select(b.cmp("eq", carry, b.c(0)), b.v("msign"), b.c(2)))
    b = block(f, "choose", reduced)
    order = b.call("ip26_compare", b.v("w"), b.c(WORK_M), b.c(WORK_C))
    b.branch(b.cmp("eq", order, b.c(0)), ("constant_larger", b.values(["w", "msign"])),
             ("midpoint_larger", b.values(["w", "msign"])))
    b = block(f, "midpoint_larger", reduced)
    b.call("ia64_copy", b.v("w"), b.c(WORK_M), b.c(WORK_N))
    borrow = b.call("ip26_subtract", b.v("w"), b.c(WORK_N), b.c(WORK_C))
    b.ret(b.select(b.cmp("eq", borrow, b.c(0)), b.v("msign"), b.c(2)))
    b = block(f, "constant_larger", reduced)
    b.call("ia64_copy", b.v("w"), b.c(WORK_C), b.c(WORK_N))
    borrow = b.call("ip26_subtract", b.v("w"), b.c(WORK_N), b.c(WORK_M))
    sign = b.op("int.sub.checked", b.c(1), b.v("msign"))
    b.ret(b.select(b.cmp("eq", borrow, b.c(0)), sign, b.c(2)))
    return f

def midpoint_cut():
    f = Function("wsp_midpoint_cut26", LOANS, returns="u32", effects="read,write,trap")
    b = block(f, "entry", LOANS)
    ok = b.all([b.cmp("eq", b.length(b.v(name)), b.c(size))
                for name, size in zip(LN, (CUT_INPUT_BYTES, CUT_OUTPUT_BYTES, CUT_WORK_BYTES))])
    b.branch(ok, ("header", b.values(LN)), ("error1", b.values(LN)))
    for code in range(1, 7):
        b = block(f, "error"+str(code), LOANS)
        b.ret(b.c(code, "u32"))
    b = block(f, "header", LOANS)
    mode = b.load(b.v("input"), 24)
    ok = b.all([b.cmp("eq", b.load(b.v("input"), off), b.c(value))
                for off, value in ((0, CUT_INPUT_MAGIC), (8, VERSION), (16, CUT_INPUT_BYTES))]
               + [b.cmp("le", mode, b.c(1))])
    b.branch(ok, ("threshold", b.values(LN)+[mode]), ("error2", b.values(LN)))
    b = block(f, "threshold", LOANS+["mode"])
    t = b.load(b.v("input"), 32)
    tm = b.op("bit.and", t, b.c(MAG))
    b.branch(b.cmp("lt", tm, b.c(MAX_INPUT_MAG_WORD)),
             ("aux", b.values(LN+["mode"])+[t,tm]), ("error3", b.values(LN)))
    b = block(f, "aux", LOANS+["mode","t","tm"])
    aux = b.load(b.v("input"), 40)
    am = b.op("bit.and", aux, b.c(MAG))
    product = b.cmp("eq", b.v("mode"), b.c(0))
    prodok = b.cmp("le", am, b.c(ONE_WORD))
    biasok = b.cmp("lt", am, b.c(MAX_INPUT_MAG_WORD))
    # select is u64-only in this builder; combine Boolean arms explicitly.
    isbias = b.cmp("eq", b.v("mode"), b.c(1))
    ok = b.boolean("or", b.boolean("and", product, prodok), b.boolean("and", isbias, biasok))
    b.branch(ok, ("domain", b.values(LN+["mode","t","tm"])+[aux,am]),
             ("error4", b.values(LN)))
    fields = LOANS+["mode","t","tm","aux","am"]
    b = block(f, "domain", fields)
    lo, hi = b.load(b.v("input"),48), b.load(b.v("input"),56)
    ok = b.all([b.cmp("le", lo, hi), b.cmp("le",hi,b.c(MAX_RANK))])
    names = LN+["mode","t","tm","aux","am","lo","hi"]
    fields = LOANS+names[3:]
    b.branch(ok, ("zero_hidden", b.values(LN+["mode","t","tm","aux","am"])+[lo,hi]),
             ("error5", b.values(LN)))
    b = block(f, "zero_hidden", fields)
    zero = b.all([b.cmp("eq",b.v("mode"),b.c(0)), b.cmp("eq",b.v("am"),b.c(0))])
    b.branch(zero, ("constant_result", b.values(names)), ("previous", b.values(names)))
    b = block(f, "constant_result", fields)
    # Numeric RN64(0 * x) >= t is true exactly for t <= 0; both zero words agree.
    negative = b.cmp("ne", b.op("bit.and", b.v("t"), b.c(SIGN)), b.c(0))
    accepts = b.boolean("or", negative, b.cmp("eq",b.v("tm"),b.c(0)))
    packed = b.op("bit.or", b.op("int.shl.checked",b.v("hi"),b.c(32)),b.v("lo"))
    winning = b.select(accepts, packed, b.c(EMPTY_PACKED))
    b.fill(b.v("w")); b.fill(b.v("output"))
    for off,value in ((0,b.c(CUT_OUTPUT_MAGIC)),(8,b.c(VERSION)),(24,b.c(1)),
                      (40,winning),(16,b.c(1))):
        b.store(b.v("output"),off,value)
    b.ret(b.c(0,"u32"))
    b = block(f, "previous", fields)
    zero = b.cmp("eq",b.v("tm"),b.c(0))
    b.branch(zero, ("previous_zero", b.values(names)), ("previous_nonzero",b.values(names)))
    b = block(f, "previous_zero", fields)
    b.jump("initialize",*b.values(names),b.c(SIGN|1),b.c(1))
    b = block(f, "previous_nonzero", fields)
    negative = b.cmp("ne",b.op("bit.and",b.v("t"),b.c(SIGN)),b.c(0))
    b.branch(negative,("previous_negative",b.values(names)),("previous_positive",b.values(names)))
    b = block(f, "previous_negative", fields)
    prev = b.op("int.add.checked",b.v("t"),b.c(1))
    b.jump("initialize",*b.values(names),prev,b.c(1))
    b = block(f, "previous_positive", fields)
    prev = b.op("int.sub.checked",b.v("t"),b.c(1))
    b.jump("initialize",*b.values(names),prev,b.c(0))
    fields += ["prev","msign"]
    names += ["prev","msign"]
    b = block(f, "initialize", fields)
    b.fill(b.v("w"))
    b.call("ia64_decode_magnitude",b.v("w"),b.c(WORK_M),b.v("prev"),b.c(0))
    b.call("ia64_decode_magnitude",b.v("w"),b.c(WORK_T),b.v("t"),b.c(0))
    carry = b.call("ia64_add_magnitude",b.v("w"),b.c(WORK_M),b.c(WORK_T))
    b.branch(b.cmp("eq",carry,b.c(0)),("mode",b.values(names)),("error6",b.values(LN)))
    b = block(f, "mode", fields)
    b.branch(b.cmp("eq",b.v("mode"),b.c(0)),("product",b.values(names)),("bias",b.values(names)))
    b = block(f, "product", fields)
    b.call("ia64_copy",b.v("w"),b.c(WORK_M),b.c(WORK_N))
    b.call("ia64_decode_magnitude",b.v("w"),b.c(WORK_D),b.v("aux"),b.c(1))
    hs = b.op("int.shr.checked",b.v("aux"),b.c(63))
    ns = b.op("bit.xor",b.v("msign"),hs)
    le = b.op("int.shl.checked",hs,b.c(2))
    keep = LN+["t","lo","hi","prev"]
    nextfields = LOANS+["t","lo","hi","prev","negative","le"]
    b.jump("capacity",*b.values(keep),ns,le)
    b = block(f, "bias", fields)
    b.call("ia64_decode_magnitude",b.v("w"),b.c(WORK_C),b.v("aux"),b.c(1))
    # D=2^1075: limb16, bit51. All other words were zeroed.
    b.store(b.v("w"),WORK_D+16*8,b.c(1<<51))
    ns = b.call("mc26_signed_difference",b.v("w"),b.v("msign"),b.v("aux"))
    b.branch(b.cmp("le",ns,b.c(1)),("capacity",b.values(keep)+[ns,b.c(0)]),
             ("error6",b.values(LN)))
    b = block(f, "capacity", nextfields)
    nb = b.call("ip26_bitlen_work",b.v("w"),b.c(WORK_N))
    db = b.call("ip26_bitlen_work",b.v("w"),b.c(WORK_D))
    ok = b.all([b.cmp("le",nb,b.c(MAX_NUMERATOR_BITS)),b.cmp("gt",db,b.c(0)),
                b.cmp("le",db,b.c(MAX_DENOMINATOR_BITS))])
    negative = b.select(b.cmp("eq",nb,b.c(0)),b.c(0),b.v("negative"))
    closed = b.op("int.sub.checked",b.c(1),b.op("bit.and",b.v("t"),b.c(1)))
    control = b.op("bit.or",b.op("bit.or",negative,b.op("int.shl.checked",closed,b.c(1))),b.v("le"))
    outnames = LN+["lo","hi","prev","control","nb","db"]
    outfields = LOANS+outnames[3:]
    b.branch(ok,("write_header",b.values(LN+["lo","hi","prev"])+[control,nb,db]),
             ("error6",b.values(LN)))
    b = block(f, "write_header", outfields)
    b.fill(b.v("output"))
    for off,val in ((0,b.c(CUT_OUTPUT_MAGIC)),(8,b.c(VERSION)),(24,b.c(0)),
                    (32,b.v("prev")),(40,b.v("control")),(48,b.v("nb")),(56,b.v("db")),
                    (64,b.c(H26_INPUT_MAGIC)),(72,b.c(VERSION)),(80,b.c(H26_INPUT_BYTES)),
                    (88,b.c(LIMBS)),(96,b.v("control")),(104,b.v("lo")),(112,b.v("hi"))):
        b.store(b.v("output"),off,val)
    b.jump("copy",*b.values(LN),b.c(0))
    copyfields = LOANS+["i"]
    b = block(f, "copy", copyfields)
    b.branch(b.cmp("eq",b.v("i"),b.c(LIMBS)),("done",b.values(LN)),
             ("copy_word",b.values(LN+["i"])))
    b = block(f, "copy_word", copyfields)
    delta = b.op("int.mul.checked",b.v("i"),b.c(8))
    nv = b.load(b.v("w"),b.op("int.add.checked",b.c(WORK_N),delta))
    dv = b.load(b.v("w"),b.op("int.add.checked",b.c(WORK_D),delta))
    b.store(b.v("output"),b.op("int.add.checked",b.c(128),delta),nv)
    b.store(b.v("output"),b.op("int.add.checked",b.c(336),delta),dv)
    b.jump("copy",*b.values(LN),b.op("int.add.checked",b.v("i"),b.c(1)))
    b = block(f, "done", LOANS)
    b.store(b.v("output"),16,b.c(1))
    b.ret(b.c(0,"u32"))
    return f
