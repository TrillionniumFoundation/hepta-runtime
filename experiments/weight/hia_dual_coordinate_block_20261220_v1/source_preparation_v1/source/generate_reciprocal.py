"""Emit an exact RNE reciprocal for a proven finite d in [1,2], using u64."""
from belief_layout import ONE, HALF, TWO, FRAC

def append_reciprocal(b):
    c = b.fn("b49_reciprocal_one_two_rne", [("d","u64")], ["trap"], "u64")
    b.branch(b.cmp("eq",c["d"],b.const(ONE,"u64")), "one", [], "check_two", [c["d"]])
    b.block("one",[]);b.ret(b.const(ONE,"u64"))
    c=b.block("check_two",[("d","u64")])
    b.branch(b.cmp("eq",c["d"],b.const(TWO,"u64")), "two", [], "interior", [c["d"]])
    b.block("two",[]);b.ret(b.const(HALF,"u64"))
    c=b.block("interior",[("d","u64")])
    m=b.binary("bit.or",b.binary("bit.and",c["d"],b.const(FRAC,"u64")),b.const(1<<52,"u64"))
    state=[("m","u64"),("q","u64"),("r","u64"),("k","usize")]
    b.jump("divide",[m,b.const(0,"u64"),b.const(1<<52,"u64"),b.const(0)])
    c=b.block("divide",state)
    b.branch(b.cmp("lt",c["k"],b.const(53)), "bit", list(c.values()), "round", list(c.values()))
    c=b.block("bit",state)
    c["q2"]=b.add(c["q"],c["q"]);c["r2"]=b.add(c["r"],c["r"])
    bit_state=state+[("q2","u64"),("r2","u64")]
    b.branch(b.cmp("ge",c["r2"],c["m"]), "take", list(c.values()), "skip", list(c.values()))
    c=b.block("take",bit_state)
    remainder=b.binary("int.sub.checked",c["r2"],c["m"])
    b.jump("divide",[c["m"],b.add(c["q2"],b.const(1,"u64")),remainder,b.add(c["k"],b.const(1))])
    c=b.block("skip",bit_state)
    b.jump("divide",[c["m"],c["q2"],c["r2"],b.add(c["k"],b.const(1))])
    c=b.block("round",state)
    twice=b.add(c["r"],c["r"])
    odd=b.cmp("ne",b.binary("bit.and",c["q"],b.const(1,"u64")),b.const(0,"u64"))
    up=b.any(b.cmp("gt",twice,c["m"]),b.all(b.cmp("eq",twice,c["m"]),odd))
    increment=b.op("select",[up,b.const(1,"u64"),b.const(0,"u64")],"u64")
    q=b.add(c["q"],increment)
    # q*m+r=2^105 before rounding; q is a 53-bit significand.
    # Store q-2^52 in the fraction field, never the complete q.
    fraction=b.binary("int.sub.checked",q,b.const(1<<52,"u64"))
    b.ret(b.add(b.const(HALF,"u64"),fraction))
    b.end()

