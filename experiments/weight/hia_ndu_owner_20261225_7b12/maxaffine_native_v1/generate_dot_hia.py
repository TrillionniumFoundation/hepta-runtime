# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual coefficient/belief dot arithmetic in bounded integer HIA."""
from pathlib import Path
import struct
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"risk53_native_v1"))
from hia_builder import Builder
from dot_contract import (Q, LOWER, UPPER, DIM, MAX_VECTORS, HEADER, INPUT_BYTES,
    VECTOR_BYTES, OUTPUT_BASE, MAGIC_IN, MAGIC_OUT, PROFILE_SHA, TARGET)

DECODE="alpha48_decode_grid_word"
MULTIPLY="alpha48_directed_product"
BAD=-(1<<63)


def source_text():
    b=Builder();b.lines[0]="hia-asm.v1 hepta.hia.program.v9 alpha33_q48_maxdot_v1"
    def cu(value):return b.const(value,"u64")
    def ci(value):return b.const(value,"i64")
    def sub(left,right):return b.binary("int.sub.checked",left,right)
    def choose(test,yes,no):return b.op("select",[test,yes,no],yes.typ)
    def call_decode(word):return b.op("call",[word],"i64",{"function":DECODE})
    def fields(context,spec):return [context[key] for key,_ in spec]

    c=b.fn(DECODE,[("word","u64")],["trap"],"i64")
    b.branch(b.cmp("eq",c["word"],cu(0)),"zero",[],"exponent",[c["word"]])
    c=b.block("zero",[]);b.ret(ci(0))
    c=b.block("exponent",[("word","u64")])
    exponent=b.binary("bit.and",b.binary("int.shr.checked",c["word"],cu(52)),cu(2047))
    valid=b.all(b.cmp("ge",exponent,cu(975)),b.cmp("le",exponent,cu(1027)))
    b.branch(valid,"grid",[c["word"],exponent],"invalid",[])
    c=b.block("grid",[("word","u64"),("exponent","u64")])
    significand=b.binary("bit.or",b.binary("bit.and",c["word"],cu((1<<52)-1)),cu(1<<52))
    shift=sub(cu(1027),c["exponent"])
    discarded=sub(b.binary("int.shl.checked",cu(1),shift),cu(1))
    aligned=b.cmp("eq",b.binary("bit.and",significand,discarded),cu(0))
    magnitude=b.binary("int.shr.checked",significand,shift)
    negative=b.cmp("ne",b.binary("int.shr.checked",c["word"],cu(63)),cu(0))
    signed=b.cast(choose(negative,b.binary("int.sub.wrap",cu(0),magnitude),magnitude),"i64")
    valid=b.all(aligned,b.cmp("ge",signed,ci(LOWER)),b.cmp("le",signed,ci(UPPER)))
    b.branch(valid,"decoded",[signed],"invalid",[])
    c=b.block("decoded",[("value","i64")]);b.ret(c["value"])
    c=b.block("invalid",[]);b.ret(ci(BAD));b.end()

    c=b.fn(MULTIPLY,[("coefficient","i64"),("belief","u64"),("upper","bool")],["trap"],"i64")
    negative=b.cmp("lt",c["coefficient"],ci(0))
    word=b.cast(c["coefficient"],"u64")
    magnitude=choose(negative,b.binary("int.sub.wrap",cu(0),word),word)
    radix=cu(1<<24)
    mh=b.binary("int.div.checked",magnitude,radix)
    ml=b.binary("int.rem.checked",magnitude,radix)
    bh=b.binary("int.div.checked",c["belief"],radix)
    bl=b.binary("int.rem.checked",c["belief"],radix)
    low=b.mul(ml,bl)
    cross=b.add(b.mul(mh,bl),b.mul(ml,bh))
    tail=b.add(b.mul(b.binary("int.rem.checked",cross,radix),radix),low)
    quotient=b.add(b.add(b.mul(mh,bh),b.binary("int.div.checked",cross,radix)),
                   b.binary("int.div.checked",tail,cu(Q)))
    remainder=b.binary("int.rem.checked",tail,cu(Q))
    away=b.all(b.cmp("ne",remainder,cu(0)),b.cmp("ne",c["upper"],negative))
    quotient=b.add(quotient,choose(away,cu(1),cu(0)))
    signed=choose(negative,b.binary("int.sub.wrap",cu(0),quotient),quotient)
    b.ret(b.cast(signed,"i64"));b.end()

    common=[("descriptor","readbuf"),("weights","readbuf"),("out","mutbuf"),("count","usize")]
    c=b.fn(TARGET,common[:-1],["read","write","trap"])
    length=b.op("buffer.len",[c["descriptor"]],"usize")
    c=b.guard(b.cmp("eq",length,b.const(INPUT_BYTES)),10,c)
    header=[b.load(c["descriptor"],b.const(index*8)) for index in range(12)]
    checks=[b.cmp("eq",header[index],cu(value)) for index,value in ((0,MAGIC_IN),(1,1),(3,DIM),(4,48))]
    checks += [b.cmp("eq",b.load(c["descriptor"],b.const(96+index*8)),cu(value))
               for index,value in enumerate(struct.unpack("<4Q",bytes.fromhex(PROFILE_SHA)))]
    c["count"]=b.cast(header[2],"usize")
    for name,index in (("root",5),("node",6),("action",7),("start",8),("belief_index",9),("tick",10),("mask",11)):
        c[name]=header[index]
    c=b.guard(b.all(*checks),11,c)
    bounds=b.all(b.cmp("ge",c["count"],b.const(1)),b.cmp("le",c["count"],b.const(MAX_VECTORS)),
        b.cmp("lt",c["root"],cu(3)),b.cmp("lt",c["node"],cu(4096)),b.cmp("lt",c["action"],cu(6)),
        b.cmp("le",c["start"],cu(16384)),b.cmp("lt",c["belief_index"],cu(35)),b.cmp("le",c["tick"],cu(6)))
    c=b.guard(bounds,12,c)
    early=b.all(b.cmp("lt",c["tick"],cu(6)),b.any(*(b.cmp("eq",c["mask"],cu(mask)) for mask in (51,55,59))))
    terminal=b.all(b.cmp("eq",c["tick"],cu(6)),b.cmp("eq",c["mask"],cu(49)))
    enabled=b.cmp("ne",b.binary("bit.and",c["mask"],b.binary("int.shl.checked",cu(1),c["action"])),cu(0))
    c=b.guard(b.all(b.any(early,terminal),enabled,
        b.cmp("le",c["start"],sub(cu(16384),b.cast(c["count"],"u64")))),12,c)
    weight_length=b.op("buffer.len",[c["weights"]],"usize")
    output_length=b.op("buffer.len",[c["out"]],"usize")
    c=b.guard(b.all(b.cmp("eq",weight_length,b.mul(c["count"],b.const(VECTOR_BYTES))),
        b.cmp("eq",output_length,b.add(b.const(OUTPUT_BASE),b.mul(c["count"],b.const(16))))),13,c)
    present=[]
    for offset in range(128,HEADER,32):
        present.append(b.any(*(b.cmp("ne",b.load(c["descriptor"],b.const(offset+index*8)),cu(0)) for index in range(4))))
    c=b.guard(b.all(*present),14,c)
    belief_spec=common+[("coordinate","usize"),("sum_lower","i64"),("sum_upper","i64")]
    b.jump("belief_loop",fields(c,common)+[b.const(0),ci(0),ci(0)])
    c=b.block("belief_loop",belief_spec)
    b.branch(b.cmp("lt",c["coordinate"],b.const(DIM)),"belief_pair",list(c.values()),"belief_sum",list(c.values()))
    c=b.block("belief_pair",belief_spec)
    offset=b.add(b.const(HEADER),b.mul(c["coordinate"],b.const(16)))
    lower=call_decode(b.load(c["descriptor"],offset))
    upper=call_decode(b.load(c["descriptor"],offset,8))
    valid=b.all(b.cmp("ge",lower,ci(0)),b.cmp("le",lower,upper),
        b.cmp("le",upper,b.add(lower,ci(1))),b.cmp("le",upper,ci(Q)))
    b.errors.add(15)
    b.branch(valid,"belief_accumulate",list(c.values())+[lower,upper],"error_15",[])
    c=b.block("belief_accumulate",belief_spec+[("lower","i64"),("upper","i64")])
    b.jump("belief_loop",fields(c,common)+[b.add(c["coordinate"],b.const(1)),
        b.add(c["sum_lower"],c["lower"]),b.add(c["sum_upper"],c["upper"])])
    c=b.block("belief_sum",belief_spec)
    valid=b.all(b.cmp("le",c["sum_lower"],ci(Q)),b.cmp("ge",c["sum_upper"],ci(Q)))
    b.errors.add(16)
    b.branch(valid,"weights_loop",fields(c,common)+[b.const(0)],"error_16",[])
    weight_spec=common+[("coordinate","usize")]
    c=b.block("weights_loop",weight_spec)
    b.branch(b.cmp("lt",c["coordinate"],b.mul(c["count"],b.const(DIM))),
        "weight_pair",list(c.values()),"initialize_output",fields(c,common))
    c=b.block("weight_pair",weight_spec)
    offset=b.mul(c["coordinate"],b.const(16))
    lower=call_decode(b.load(c["weights"],offset))
    upper=call_decode(b.load(c["weights"],offset,8))
    valid=b.all(b.cmp("ge",lower,ci(LOWER)),b.cmp("le",lower,upper),
        b.cmp("le",upper,b.add(lower,ci(1))),b.cmp("le",upper,ci(UPPER)))
    b.errors.add(17)
    b.branch(valid,"weights_loop",fields(c,common)+[b.add(c["coordinate"],b.const(1))],"error_17",[])
    c=b.block("initialize_output",common)
    for index in range(HEADER//8):
        value=cu(MAGIC_OUT) if index==0 else b.load(c["descriptor"],b.const(index*8))
        b.op("buffer.store.u64.le",[c["out"],b.const(index*8),value])
    vector_spec=common+[("vector","usize"),("maximum_lower","i64"),("maximum_upper","i64"),
                        ("lower_argmax","usize"),("upper_argmax","usize")]
    b.jump("vector_loop",fields(c,common)+[b.const(0),ci(-1024*Q),ci(-1024*Q),b.const(0),b.const(0)])
    c=b.block("vector_loop",vector_spec)
    b.branch(b.cmp("lt",c["vector"],c["count"]),"term_loop",
        list(c.values())+[b.const(0),ci(0),ci(0)],"finish",list(c.values()))
    term_spec=vector_spec+[("coordinate","usize"),("lower","i64"),("upper","i64")]
    c=b.block("term_loop",term_spec)
    b.branch(b.cmp("lt",c["coordinate"],b.const(DIM)),"term",list(c.values()),"vector_done",list(c.values()))
    c=b.block("term",term_spec)
    within=b.mul(c["coordinate"],b.const(16))
    weight_at=b.add(b.mul(c["vector"],b.const(VECTOR_BYTES)),within)
    belief_at=b.add(b.const(HEADER),within)
    alpha_lower=call_decode(b.load(c["weights"],weight_at))
    alpha_upper=call_decode(b.load(c["weights"],weight_at,8))
    belief_lower=b.cast(call_decode(b.load(c["descriptor"],belief_at)),"u64")
    belief_upper=b.cast(call_decode(b.load(c["descriptor"],belief_at,8)),"u64")
    low_mass=choose(b.cmp("lt",alpha_lower,ci(0)),belief_upper,belief_lower)
    high_mass=choose(b.cmp("lt",alpha_upper,ci(0)),belief_lower,belief_upper)
    product_lower=b.op("call",[alpha_lower,low_mass,b.const(False,"bool")],"i64",{"function":MULTIPLY})
    product_upper=b.op("call",[alpha_upper,high_mass,b.const(True,"bool")],"i64",{"function":MULTIPLY})
    b.jump("term_loop",fields(c,vector_spec)+[b.add(c["coordinate"],b.const(1)),
        b.add(c["lower"],product_lower),b.add(c["upper"],product_upper)])
    c=b.block("vector_done",term_spec)
    offset=b.add(b.const(OUTPUT_BASE),b.mul(c["vector"],b.const(16)))
    b.op("buffer.store.u64.le",[c["out"],offset,b.cast(c["lower"],"u64")])
    b.op("buffer.store.u64.le",[c["out"],b.add(offset,b.const(8)),b.cast(c["upper"],"u64")])
    better_lower=b.cmp("gt",c["lower"],c["maximum_lower"])
    better_upper=b.cmp("gt",c["upper"],c["maximum_upper"])
    b.jump("vector_loop",fields(c,common)+[b.add(c["vector"],b.const(1)),
        choose(better_lower,c["lower"],c["maximum_lower"]),
        choose(better_upper,c["upper"],c["maximum_upper"]),
        choose(better_lower,c["vector"],c["lower_argmax"]),
        choose(better_upper,c["vector"],c["upper_argmax"])])
    c=b.block("finish",vector_spec)
    for index,name in enumerate(("maximum_lower","maximum_upper","lower_argmax","upper_argmax")):
        b.op("buffer.store.u64.le",[c["out"],b.const(HEADER+8*index),b.cast(c[name],"u64")])
    b.ret(b.const(0,"u32"));b.end()
    return "\n".join(b.lines)+"\n"


if __name__ == "__main__":
    print(source_text(),end="")
