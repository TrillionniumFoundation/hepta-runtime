"""SOURCE_ONLY HIA inverse-add generator. main authors text; no compiler import."""
from pathlib import Path
from asm_builder import Function
from generate_limb_helpers import args, bitlen_function, compare, subtract
from reused_scalar_helpers import bit_length
from generate_inverse_helpers import (copy_magnitude, add_magnitude,
    decode_magnitude, quotient_low64, low_nonzero)
from layout import (INPUT_BYTES, OUTPUT_BYTES, WORK_BYTES, INPUT_MAGIC,
    OUTPUT_MAGIC, VERSION, SIGN, MAG, MAX_INPUT_MAG_WORD,
    MAX_RESULT_NUMERATOR_BITS, WORK_M, WORK_T, WORK_C, WORK_N)


def inverse_add():
    loans = [("input", "readbuf"), ("output", "mutbuf"), ("w", "mutbuf")]
    ln = ["input", "output", "w"]
    f = Function("wsp_inverse_add64", loans, returns="u32", effects="read,write,trap")
    b = f.block("entry", loans)
    checks = []
    for i, (name, size) in enumerate(zip(ln, (INPUT_BYTES, OUTPUT_BYTES, WORK_BYTES))):
        actual = b.length("length_"+str(i), b.v(name))
        checks.append(b.cmp("length_ok_"+str(i), "eq", actual, b.c("size_"+str(i), size)))
    joined = b.boolean("first_two", "and", checks[0], checks[1])
    valid = b.boolean("valid", "and", joined, checks[2])
    b.branch(valid, ("header", args(b, ln)), ("error_1", args(b, ln)))
    for code in range(1, 7):
        e=f.block("error_"+str(code), loans);e.ret(e.c("status", code, "u32"))
    b = f.block("header", loans); checks=[]
    for i,(off,value) in enumerate(((0,INPUT_MAGIC),(8,VERSION),(16,INPUT_BYTES),(40,0),(48,0),(56,0))):
        word=b.load("word_"+str(i),b.v("input"),b.c("offset_"+str(i),off))
        checks.append(b.cmp("check_"+str(i),"eq",word,b.c("expected_"+str(i),value)))
    valid=checks[0]
    for i,c in enumerate(checks[1:]):valid=b.boolean("join_"+str(i),"and",valid,c)
    b.branch(valid,("threshold",args(b,ln)),("error_2",args(b,ln)))
    b=f.block("threshold",loans)
    t=b.load("t",b.v("input"),b.c("offset",24));tm=b.op("tm","bit.and",[t,b.c("mask",MAG)])
    valid=b.cmp("valid","lt",tm,b.c("limit",MAX_INPUT_MAG_WORD))
    b.branch(valid,("constant",args(b,ln)+[t,tm]),("error_3",args(b,ln)))
    b=f.block("constant",loans+["t","tm"])
    c=b.load("c",b.v("input"),b.c("offset",32));cm=b.op("cm","bit.and",[c,b.c("mask",MAG)])
    valid=b.cmp("valid","lt",cm,b.c("limit",MAX_INPUT_MAG_WORD))
    b.branch(valid,("previous",args(b,ln+["t","tm"])+[c]),("error_4",args(b,ln)))
    b=f.block("previous",loans+["t","tm","c"])
    zero=b.cmp("zero","eq",b.v("tm"),b.c("z",0))
    b.branch(zero,("previous_zero",args(b,ln+["t","c"])),("previous_nonzero",args(b,ln+["t","c"])))
    b=f.block("previous_zero",loans+["t","c"])
    b.jump("initialize",*args(b,ln+["t","c"]),b.c("previous",SIGN|1),b.c("mid_negative",1))
    b=f.block("previous_nonzero",loans+["t","c"])
    sign=b.op("sign","int.shr.checked",[b.v("t"),b.c("shift",63)])
    negative=b.cmp("negative","ne",sign,b.c("zero",0))
    b.branch(negative,("previous_negative",args(b,ln+["t","c"])),("previous_positive",args(b,ln+["t","c"])))
    b=f.block("previous_negative",loans+["t","c"])
    previous=b.op("previous","int.add.checked",[b.v("t"),b.c("one",1)])
    b.jump("initialize",*args(b,ln+["t","c"]),previous,b.c("mid_negative",1))
    b=f.block("previous_positive",loans+["t","c"])
    previous=b.op("previous","int.sub.checked",[b.v("t"),b.c("one",1)])
    b.jump("initialize",*args(b,ln+["t","c"]),previous,b.c("mid_negative",0))
    fields=loans+["t","c","prev","msign"]
    names=ln+["t","c","prev","msign"]
    b=f.block("initialize",fields)
    b.void("buffer.fill",[b.v("w"),b.c("zero_byte",0,"u8")])
    b.call("decode_p","ia64_decode_magnitude",[b.v("w"),b.c("base_m",WORK_M),b.v("prev"),b.c("extra_p",0)])
    b.call("decode_t","ia64_decode_magnitude",[b.v("w"),b.c("base_t",WORK_T),b.v("t"),b.c("extra_t",0)])
    b.call("decode_c","ia64_decode_magnitude",[b.v("w"),b.c("base_c",WORK_C),b.v("c"),b.c("extra_c",1)])
    carry=b.call("carry","ia64_add_magnitude",[b.v("w"),b.c("sum_m",WORK_M),b.c("sum_t",WORK_T)])
    ok=b.cmp("no_carry","eq",carry,b.c("zero",0))
    b.branch(ok,("choose_sign",args(b,names)),("error_5",args(b,ln)))
    b=f.block("choose_sign",fields)
    csign=b.op("csign","int.shr.checked",[b.v("c"),b.c("sign_shift",63)])
    lowbit=b.op("lowbit","bit.and",[b.v("t"),b.c("unit",1)])
    closed=b.op("closed","int.sub.checked",[b.c("one",1),lowbit])
    same=b.cmp("same_sign","eq",csign,b.v("msign"))
    reduced=loans+["prev","closed","msign"]
    rn=ln+["prev","closed","msign"]
    vals=args(b,ln+["prev"])+[closed,b.v("msign")]
    b.branch(same,("subtract_select",vals),("add_constant",vals))
    b=f.block("add_constant",reduced)
    b.call("copy","ia64_copy",[b.v("w"),b.c("from_m",WORK_M),b.c("to_n",WORK_N)])
    carry=b.call("carry","ia64_add_magnitude",[b.v("w"),b.c("base_n",WORK_N),b.c("base_c",WORK_C)])
    ok=b.cmp("no_carry","eq",carry,b.c("zero",0))
    b.branch(ok,("magnitude_done",args(b,ln+["prev","closed"])+[b.v("msign")]),("error_5",args(b,ln)))
    b=f.block("subtract_select",reduced)
    order=b.call("order","ip26_compare",[b.v("w"),b.c("base_m",WORK_M),b.c("base_c",WORK_C)])
    less=b.cmp("less","eq",order,b.c("zero",0))
    b.branch(less,("constant_larger",args(b,rn)),("midpoint_larger",args(b,rn)))
    b=f.block("midpoint_larger",reduced)
    b.call("copy","ia64_copy",[b.v("w"),b.c("from_m",WORK_M),b.c("to_n",WORK_N)])
    borrow=b.call("borrow","ip26_subtract",[b.v("w"),b.c("base_n",WORK_N),b.c("base_c",WORK_C)])
    ok=b.cmp("no_borrow","eq",borrow,b.c("zero",0))
    b.branch(ok,("magnitude_done",args(b,ln+["prev","closed"])+[b.v("msign")]),("error_5",args(b,ln)))
    b=f.block("constant_larger",reduced)
    b.call("copy","ia64_copy",[b.v("w"),b.c("from_c",WORK_C),b.c("to_n",WORK_N)])
    borrow=b.call("borrow","ip26_subtract",[b.v("w"),b.c("base_n",WORK_N),b.c("base_m",WORK_M)])
    negative=b.op("negative","int.sub.checked",[b.c("one",1),b.v("msign")])
    ok=b.cmp("no_borrow","eq",borrow,b.c("zero",0))
    b.branch(ok,("magnitude_done",args(b,ln+["prev","closed"])+[negative]),("error_5",args(b,ln)))
    fields=loans+["prev","closed","negative"]
    b=f.block("magnitude_done",fields)
    nb=b.call("nb","ip26_bitlen_work",[b.v("w"),b.c("base_n",WORK_N)])
    ok=b.cmp("within","le",nb,b.c("maxbits",MAX_RESULT_NUMERATOR_BITS))
    iszero=b.cmp("zero","eq",nb,b.c("z",0))
    negative=b.select("canonical_negative",iszero,b.c("positive_zero",0),b.v("negative"))
    fields=loans+["prev","closed","negative","nb"]
    names=ln+["prev","closed","negative","nb"]
    b.branch(ok,("quotient",args(b,ln+["prev","closed"])+[negative,nb]),("error_5",args(b,ln)))
    b=f.block("quotient",fields)
    large=b.cmp("large","gt",b.v("nb"),b.c("minimum_length",54))
    chosen=b.select("chosen",large,b.v("nb"),b.c("minimum",54))
    k=b.op("k","int.sub.checked",[chosen,b.c("significand",53)])
    q=b.call("q","ia64_quotient_low64",[b.v("w"),b.c("q_base",WORK_N),k])
    sticky=b.call("sticky","ia64_low_nonzero",[b.v("w"),b.c("s_base",WORK_N),k])
    exact=b.op("exact","int.sub.checked",[b.c("one",1),sticky])
    qok=b.cmp("qok","lt",q,b.c("max_q",1<<53));kok=b.cmp("kok","le",k,b.c("max_k",1531))
    ok=b.boolean("ok","and",qok,kok)
    allfields=fields+["k","q","exact"]
    allnames=names+["k","q","exact"]
    b.branch(ok,("pack_select",args(b,names)+[k,q,exact]),("error_6",args(b,ln)))
    b=f.block("pack_select",allfields)
    sub=b.cmp("subnormal","lt",b.v("q"),b.c("min_normal",1<<52))
    b.branch(sub,("pack_subnormal",args(b,allnames)),("pack_normal",args(b,allnames)))
    b=f.block("pack_subnormal",allfields)
    ok=b.cmp("k_is_one","eq",b.v("k"),b.c("one",1))
    b.branch(ok,("signed_floor",args(b,allnames)+[b.v("q")]),("error_6",args(b,ln)))
    b=f.block("pack_normal",allfields)
    high=b.op("high","int.shl.checked",[b.v("k"),b.c("shift",52)])
    fraction=b.op("fraction","int.sub.checked",[b.v("q"),b.c("hidden",1<<52)])
    word=b.op("floorword","bit.or",[high,fraction]);b.jump("signed_floor",*args(b,allnames),word)
    fields=allfields+["floorword"];names=allnames+["floorword"]
    b=f.block("signed_floor",fields)
    isneg=b.cmp("isneg","ne",b.v("negative"),b.c("zero",0))
    b.branch(isneg,("negative_cut",args(b,names)),("positive_cut",args(b,names)))
    b=f.block("negative_cut",fields)
    negword=b.op("negword","bit.or",[b.v("floorword"),b.c("sign",SIGN)])
    floorzero=b.cmp("floorzero","eq",b.v("floorword"),b.c("zero",0))
    raw=b.select("raw",floorzero,b.c("canonical_zero",0),negword)
    opened=b.op("opened","int.sub.checked",[b.c("one",1),b.v("closed")])
    increment=b.op("increment","bit.and",[b.v("exact"),opened])
    outfields=allfields+["raw","increment"];outnames=allnames+["raw","increment"]
    b.jump("step_select",*args(b,allnames),raw,increment)
    b=f.block("positive_cut",fields)
    opened=b.op("opened","int.sub.checked",[b.c("one",1),b.v("closed")])
    inexact=b.op("inexact","int.sub.checked",[b.c("unit",1),b.v("exact")])
    increment=b.op("increment","bit.or",[opened,inexact])
    b.jump("step_select",*args(b,allnames),b.v("floorword"),increment)
    b=f.block("step_select",outfields)
    take=b.cmp("take_step","ne",b.v("increment"),b.c("zero",0))
    b.branch(take,("next_select",args(b,allnames)+[b.v("raw")]),("write",args(b,allnames)+[b.v("raw")]))
    finalfields=allfields+["raw"];finalnames=allnames+["raw"]
    b=f.block("next_select",finalfields)
    sign=b.op("sign","int.shr.checked",[b.v("raw"),b.c("shift",63)])
    negative=b.cmp("raw_is_negative","ne",sign,b.c("zero",0))
    b.branch(negative,("next_negative",args(b,finalnames)),("next_positive",args(b,finalnames)))
    b=f.block("next_negative",finalfields)
    raw=b.op("raw_next","int.sub.checked",[b.v("raw"),b.c("one",1)])
    mag=b.op("mag","bit.and",[raw,b.c("mask",MAG)])
    zero=b.cmp("iszero","eq",mag,b.c("zero",0));canonical=b.select("canonical",zero,b.c("pluszero",0),raw)
    b.jump("write",*args(b,allnames),canonical)
    b=f.block("next_positive",finalfields)
    raw=b.op("raw_next","int.add.checked",[b.v("raw"),b.c("one",1)])
    b.jump("write",*args(b,allnames),raw)
    b=f.block("write",finalfields)
    zero=b.cmp("zero","eq",b.v("nb"),b.c("z",0));zero_word=b.select("zero_word",zero,b.c("one",1),b.c("none",0))
    negbits=b.op("negbits","int.shl.checked",[b.v("negative"),b.c("negshift",1)])
    zerobits=b.op("zerobits","int.shl.checked",[zero_word,b.c("zeroshift",2)])
    exactbits=b.op("exactbits","int.shl.checked",[b.v("exact"),b.c("exactshift",3)])
    flags0=b.op("flags0","bit.or",[b.v("closed"),negbits]);flags1=b.op("flags1","bit.or",[flags0,zerobits])
    flags=b.op("flags","bit.or",[flags1,exactbits])
    khigh=b.op("khigh","int.shl.checked",[b.v("k"),b.c("kshift",53)])
    quotient=b.op("quotient","bit.or",[khigh,b.v("q")])
    pairs=((0,b.c("magic",OUTPUT_MAGIC)),(8,b.c("version",VERSION)),(24,b.v("raw")),
           (32,b.v("prev")),(40,flags),(48,b.v("nb")),(56,quotient),(16,b.c("done",1)))
    for i,(offset,value) in enumerate(pairs):b.store("store_"+str(i),b.v("output"),b.c("offset_"+str(i),offset),value)
    b.ret(b.c("status",0,"u32"))
    return f


def source_text():
    functions=[bit_length(),bitlen_function("ip26_bitlen_work","w","mutbuf"),compare(),subtract(),
        copy_magnitude(),add_magnitude(),decode_magnitude(),quotient_low64(),low_nonzero(),inverse_add()]
    return "hia-asm.v1 hepta.hia.program.v9 wsp_inverse_add64_v1\n"+"\n".join(f.render() for f in functions)+"\n"


if __name__=="__main__":
    with Path(__file__).with_name("inverse_add64.hepta").open("x",encoding="utf-8",newline="\n") as f:
        f.write(source_text())
