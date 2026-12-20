"""Reuse the qualified increasing-index 48-product plus bias arithmetic order."""
from belief_layout import *

def append_dot_and_hidden_check(b):
    c=b.fn("b49_sequential_dot48",[("g","readbuf"),("base","usize")],["read","trap"],"u64")
    state=[("g","readbuf"),("base","usize"),("k","usize"),("acc","u64")]
    b.jump("walk",[c["g"],c["base"],b.const(0),b.const(0,"u64")])
    c=b.block("walk",state)
    b.branch(b.cmp("lt",c["k"],b.const(48)), "term", list(c.values()), "bias", list(c.values()))
    c=b.block("term",state)
    delta=b.mul(c["k"],b.const(8))
    raw=b.load(c["g"],b.add(b.const(HEADER_BYTES),delta))
    w=b.op("f32.bits.widen.rne",[b.cast(raw,"u32")],"u64")
    h=b.load(c["g"],b.add(c["base"],delta))
    product=b.op("f64.bits.mul.rne",[w,h],"u64")
    acc=b.op("f64.bits.add.rne",[c["acc"],product],"u64")
    b.jump("walk",[c["g"],c["base"],b.add(c["k"],b.const(1)),acc])
    c=b.block("bias",state)
    raw=b.load(c["g"],b.const(HEADER_BYTES+48*8))
    bias=b.op("f32.bits.widen.rne",[b.cast(raw,"u32")],"u64")
    b.ret(b.op("f64.bits.add.rne",[c["acc"],bias],"u64"));b.end()

    c=b.fn("b49_validate_hidden_row",[("g","readbuf"),("i","usize")],["read","trap"])
    c["base"]=b.add(b.const(HEADER_BYTES+WEIGHT_BYTES),b.mul(c["i"],b.const(HEAD_ROW_BYTES)))
    state=[("g","readbuf"),("base","usize"),("k","usize")]
    b.jump("hidden",[c["g"],c["base"],b.const(0)])
    c=b.block("hidden",state)
    b.branch(b.cmp("lt",c["k"],b.const(HIDDEN_WORDS)), "word", list(c.values()), "valid", [])
    c=b.block("word",state)
    word=b.load(c["g"],b.add(c["base"],b.mul(c["k"],b.const(8))))
    magnitude=b.binary("bit.and",word,b.const(MAG,"u64"))
    good=b.all(b.cmp("le",magnitude,b.const(ONE,"u64")),
               b.any(b.cmp("ne",c["k"],b.const(48)),b.cmp("eq",word,b.const(ONE,"u64"))))
    c=b.guard(good,5,c)
    b.jump("hidden",[c["g"],c["base"],b.add(c["k"],b.const(1))])
    b.block("valid",[]);b.ret(b.const(0,"u32"));b.end()

