# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual HIA limb multiplication and exact signed-rational argmax."""
from pathlib import Path
import struct
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"risk53_native_v1"))
from hia_builder import Builder
from exact_contract import (LIMBS,LIMB_MAX,MAX_ROWS,HEADER,RATIONAL,ROW,OUT_ROW,SCRATCH,
    MAGIC_IN,MAGIC_OUT,PROFILE_SHA,SOURCE_PROFILE_SHA)

TARGET = "hia_risk53_exact512_argmax_v1"
MULTIPLY = "risk53_u32limb_product512"
GREATER = "risk53_signed_ratio_gt512"


def emit_multiply(b):
    common = [("g","readbuf"),("out","mutbuf"),("left","usize"),("right","usize"),("dest","usize")]
    c = b.fn(MULTIPLY,common,["read","write","trap"])
    b.jump("zero",list(c.values())+[b.const(0)])
    loop = common+[("j","usize")]
    c = b.block("zero",loop)
    b.branch(b.cmp("lt",c["j"],b.const(32)),"zero_word",list(c.values()),
             "outer",[c[k] for k,_ in common]+[b.const(0)])
    c = b.block("zero_word",loop)
    at = b.add(c["dest"],b.mul(c["j"],b.const(8)))
    b.op("buffer.store.u64.le",[c["out"],at,b.const(0,"u64")])
    b.jump("zero",[c[k] for k,_ in common]+[b.add(c["j"],b.const(1))])
    outer = common+[("i","usize")]
    c = b.block("outer",outer)
    b.branch(b.cmp("lt",c["i"],b.const(16)),"outer_start",list(c.values()),"done",[])
    c = b.block("outer_start",outer)
    a = b.load(c["g"],b.add(c["left"],b.mul(c["i"],b.const(8))))
    b.jump("inner",list(c.values())+[a,b.const(0),b.const(0,"u64")])
    inner = outer+[("a","u64"),("j","usize"),("carry","u64")]
    c = b.block("inner",inner)
    b.branch(b.cmp("lt",c["j"],b.const(16)),"multiply_add",list(c.values()),"last_carry",list(c.values()))
    c = b.block("multiply_add",inner)
    v = b.load(c["g"],b.add(c["right"],b.mul(c["j"],b.const(8))))
    at = b.add(c["dest"],b.mul(b.add(c["i"],c["j"]),b.const(8)))
    old = b.load(c["out"],at)
    total = b.add(b.add(b.mul(c["a"],v),old),c["carry"])
    low = b.binary("bit.and",total,b.const(LIMB_MAX,"u64"))
    carry = b.binary("int.shr.checked",total,b.const(32,"u64"))
    b.op("buffer.store.u64.le",[c["out"],at,low])
    b.jump("inner",[c[k] for k,_ in outer]+[c["a"],b.add(c["j"],b.const(1)),carry])
    c = b.block("last_carry",inner)
    at = b.add(c["dest"],b.mul(b.add(c["i"],b.const(16)),b.const(8)))
    b.op("buffer.store.u64.le",[c["out"],at,c["carry"]])
    b.jump("outer",[c[k] for k,_ in common]+[b.add(c["i"],b.const(1))])
    b.block("done",[])
    b.ret(b.const(0,"u32"))
    b.end()


def emit_main(b):
    def cu(value): return b.const(value,"u64")
    def fixed(g,offset): return b.load(g,b.const(offset))
    def nonzero(values): return b.any(*(b.cmp("ne",value,cu(0)) for value in values))
    def row_at(c,offset=0): return b.add(b.const(HEADER+offset),b.mul(c["i"],b.const(ROW)))
    common = [("g","readbuf"),("out","mutbuf"),("n","usize"),("source_rows","usize")]
    c = b.fn(TARGET,common[:2],["read","write","trap"])
    c["glen"],c["olen"] = b.op("buffer.len",[c["g"]],"usize"),b.op("buffer.len",[c["out"]],"usize")
    c = b.guard(b.cmp("ge",c["glen"],b.const(HEADER)),10,c)
    h = [fixed(c["g"],8*j) for j in range(48)]
    fixed_words = ((0,MAGIC_IN),(1,1),(3,ROW),(4,32),(5,16),(6,6),(8,0),(9,0),(10,0),(11,0))
    checks = [b.cmp("eq",h[k],cu(v)) for k,v in fixed_words]
    checks += [b.cmp("eq",h[12+j],cu(v)) for j,v in enumerate(struct.unpack("<8Q",
        bytes.fromhex(PROFILE_SHA)+bytes.fromhex(SOURCE_PROFILE_SHA)))]
    c["n"],c["source_rows"] = b.cast(h[2],"usize"),b.cast(h[7],"usize")
    c = b.guard(b.all(*checks),10,c)
    c = b.guard(b.all(b.cmp("ge",c["n"],b.const(1)),b.cmp("le",c["n"],c["source_rows"]),
                     b.cmp("le",c["source_rows"],b.const(MAX_ROWS))),11,c)
    c = b.guard(b.all(b.cmp("eq",c["glen"],b.add(b.const(HEADER),b.mul(c["n"],b.const(ROW)))),
        b.cmp("eq",c["olen"],b.add(b.const(HEADER+SCRATCH),b.mul(c["n"],b.const(OUT_ROW))))),12,c)
    c = b.guard(b.all(*(nonzero([fixed(c["g"],at+8*j) for j in range(4)])
                        for at in range(160,HEADER,32))),13,c)
    rowspec = common+[("i","usize")]
    b.jump("validate",[c[k] for k,_ in common]+[b.const(0)])
    c = b.block("validate",rowspec)
    b.branch(b.cmp("lt",c["i"],c["n"]),"sequence",list(c.values()),
             "apply",[c[k] for k,_ in common]+[b.const(0)])
    c = b.block("sequence",rowspec)
    seq = b.load(c["g"],row_at(c))
    b.branch(b.cmp("eq",seq,b.add(b.cast(c["i"],"u64"),cu(1))),"source_index",list(c.values()),
             "bad_row",[c["i"],b.const(1000,"u32")])
    c = b.block("source_index",rowspec)
    index = b.load(c["g"],row_at(c,8))
    b.branch(b.cmp("lt",index,b.cast(c["source_rows"],"u64")),"mask",list(c.values()),
             "bad_row",[c["i"],b.const(2000,"u32")])
    c = b.block("mask",rowspec)
    tick,mask = b.load(c["g"],row_at(c,16)),b.load(c["g"],row_at(c,24))
    before = b.all(b.cmp("lt",tick,cu(6)),b.any(*(b.cmp("eq",mask,cu(v)) for v in (51,55,59))))
    terminal = b.all(b.cmp("eq",tick,cu(6)),b.cmp("eq",mask,cu(49)))
    b.branch(b.any(before,terminal),"identity",list(c.values()),"bad_row",[c["i"],b.const(3000,"u32")])
    c = b.block("identity",rowspec)
    good = nonzero([b.load(c["g"],row_at(c,32+8*j)) for j in range(4)])
    b.branch(good,"index_order",list(c.values()),"bad_row",[c["i"],b.const(4000,"u32")])
    c = b.block("index_order",rowspec)
    b.branch(b.cmp("eq",c["i"],b.const(0)),"duplicate",list(c.values())+[b.const(0)],
             "previous_index",list(c.values()))
    c = b.block("previous_index",rowspec)
    prior = b.binary("int.sub.checked",c["i"],b.const(1))
    old = b.load(c["g"],b.add(b.const(HEADER+8),b.mul(prior,b.const(ROW))))
    current = b.load(c["g"],row_at(c,8))
    b.branch(b.cmp("gt",current,old),"duplicate",list(c.values())+[b.const(0)],
             "bad_row",[c["i"],b.const(2000,"u32")])
    dup = rowspec+[("j","usize")]
    c = b.block("duplicate",dup)
    b.branch(b.cmp("lt",c["j"],c["i"]),"duplicate_check",list(c.values()),
             "rational",[c[k] for k,_ in rowspec]+[b.const(0)])
    c = b.block("duplicate_check",dup)
    old_at = b.add(b.const(HEADER+32),b.mul(c["j"],b.const(ROW)))
    different = b.any(*(b.cmp("ne",b.load(c["g"],row_at(c,32+8*j)),b.load(c["g"],old_at,8*j)) for j in range(4)))
    b.branch(different,"duplicate",[c[k] for k,_ in rowspec]+[b.add(c["j"],b.const(1))],
             "bad_row",[c["i"],b.const(5000,"u32")])
    rat = rowspec+[("action","usize")]
    c = b.block("rational",rat)
    b.branch(b.cmp("lt",c["action"],b.const(6)),"sign",list(c.values()),
             "validate",[c[k] for k,_ in common]+[b.add(c["i"],b.const(1))])
    c = b.block("sign",rat)
    at = b.add(row_at(c,64),b.mul(c["action"],b.const(RATIONAL)))
    sign = b.load(c["g"],at)
    b.branch(b.cmp("le",sign,cu(1)),"limbs",list(c.values())+[sign,b.const(0),b.const(False,"bool"),b.const(False,"bool")],
             "bad_row",[c["i"],b.const(6000,"u32")])
    limb = rat+[("sign","u64"),("j","usize"),("num_nz","bool"),("den_nz","bool")]
    c = b.block("limbs",limb)
    b.branch(b.cmp("lt",c["j"],b.const(16)),"limb_check",list(c.values()),"denominator",list(c.values()))
    c = b.block("limb_check",limb)
    at = b.add(b.add(row_at(c,72),b.mul(c["action"],b.const(RATIONAL))),b.mul(c["j"],b.const(8)))
    num,den = b.load(c["g"],at),b.load(c["g"],at,128)
    valid = b.all(b.cmp("le",num,cu(LIMB_MAX)),b.cmp("le",den,cu(LIMB_MAX)))
    num_nz = b.any(c["num_nz"],b.cmp("ne",num,cu(0)))
    den_nz = b.any(c["den_nz"],b.cmp("ne",den,cu(0)))
    b.branch(valid,"limbs",[c[k] for k,_ in rat]+[c["sign"],b.add(c["j"],b.const(1)),num_nz,den_nz],
             "bad_row",[c["i"],b.const(6000,"u32")])
    c = b.block("denominator",limb)
    valid = b.all(c["den_nz"],b.any(b.cmp("eq",c["sign"],cu(0)),c["num_nz"]))
    b.branch(valid,"stop",[c[k] for k,_ in rat]+[c["num_nz"]],
             "bad_row",[c["i"],b.const(6000,"u32")])
    c = b.block("stop",rat+[("num_nz","bool")])
    valid = b.any(b.cmp("ne",c["action"],b.const(0)),b.op("bool.not",[c["num_nz"]],"bool"))
    b.branch(valid,"rational",[c[k] for k,_ in rowspec]+[b.add(c["action"],b.const(1))],
             "bad_row",[c["i"],b.const(7000,"u32")])
    c = b.block("apply",rowspec)
    b.branch(b.cmp("lt",c["i"],c["n"]),"actions",list(c.values())+[b.const(1),b.const(0),cu(0)],
             "finish",[c[k] for k,_ in common])
    action_spec = rowspec+[("action","usize"),("best","usize"),("comparisons","u64")]
    c = b.block("actions",action_spec)
    b.branch(b.cmp("lt",c["action"],b.const(6)),"action_mask",list(c.values()),
             "emit_row",[c[k] for k,_ in rowspec]+[c["best"],c["comparisons"]])
    c = b.block("action_mask",action_spec)
    mask = b.load(c["g"],row_at(c,24))
    bit = b.binary("int.shl.checked",cu(1),b.cast(c["action"],"u64"))
    legal = b.cmp("ne",b.binary("bit.and",mask,bit),cu(0))
    b.branch(legal,"action_compare",list(c.values()),"actions",
        [c[k] for k,_ in rowspec]+[b.add(c["action"],b.const(1)),c["best"],c["comparisons"]])
    c = b.block("action_compare",action_spec)
    left = b.add(row_at(c,64),b.mul(c["action"],b.const(RATIONAL)))
    right = b.add(row_at(c,64),b.mul(c["best"],b.const(RATIONAL)))
    work = b.add(b.const(HEADER),b.mul(c["n"],b.const(OUT_ROW)))
    greater = b.op("call",[c["g"],c["out"],left,right,work],"bool",{"function":GREATER})
    best = b.op("select",[greater,c["action"],c["best"]],"usize")
    b.jump("actions",[c[k] for k,_ in rowspec]+[b.add(c["action"],b.const(1)),best,b.add(c["comparisons"],cu(1))])
    c = b.block("emit_row",rowspec+[("best","usize"),("comparisons","u64")])
    output_at = b.add(b.const(HEADER),b.mul(c["i"],b.const(OUT_ROW)))
    words = [b.load(c["g"],row_at(c,8*j)) for j in range(4)]
    words += [b.cast(c["best"],"u64"),c["comparisons"]]
    words += [b.load(c["g"],row_at(c,32+8*j)) for j in range(4)]
    for j,value in enumerate(words):
        b.op("buffer.store.u64.le",[c["out"],b.add(output_at,b.const(8*j)),value])
    b.jump("apply",[c[k] for k,_ in common]+[b.add(c["i"],b.const(1))])
    c = b.block("finish",common)
    for j in range(48):
        value = cu(MAGIC_OUT) if j == 0 else cu(OUT_ROW) if j == 3 else fixed(c["g"],8*j)
        b.op("buffer.store.u64.le",[c["out"],b.const(8*j),value])
    work = b.add(b.const(HEADER),b.mul(c["n"],b.const(OUT_ROW)))
    for j in range(64):
        b.op("buffer.store.u64.le",[c["out"],b.add(work,b.const(8*j)),cu(0)])
    b.ret(b.const(0,"u32"))
    c = b.block("bad_row",[("i","usize"),("code","u32")])
    b.ret(b.add(b.cast(c["i"],"u32"),c["code"]))
    b.end()


def emit_greater(b):
    common = [("g","readbuf"),("out","mutbuf"),("left","usize"),("right","usize"),("work","usize")]
    c = b.fn(GREATER,common,["read","write","trap"],"bool")
    left_sign,right_sign = b.load(c["g"],c["left"]),b.load(c["g"],c["right"])
    negative = b.cmp("eq",left_sign,b.const(1,"u64"))
    b.branch(b.cmp("ne",left_sign,right_sign),"different_sign",[negative],
             "products",list(c.values())+[negative])
    c = b.block("different_sign",[("negative","bool")])
    b.ret(b.op("bool.not",[c["negative"]],"bool"))
    product = common+[("negative","bool")]
    c = b.block("products",product)
    b.op("call",[c["g"],c["out"],b.add(c["left"],b.const(8)),
        b.add(c["right"],b.const(136)),c["work"]],"u32",{"function":MULTIPLY})
    b.op("call",[c["g"],c["out"],b.add(c["right"],b.const(8)),
        b.add(c["left"],b.const(136)),b.add(c["work"],b.const(256))],"u32",{"function":MULTIPLY})
    b.jump("compare",[c["out"],c["work"],c["negative"],b.const(32)])
    loop = [("out","mutbuf"),("work","usize"),("negative","bool"),("j","usize")]
    c = b.block("compare",loop)
    b.branch(b.cmp("gt",c["j"],b.const(0)),"compare_word",list(c.values()),"equal",[])
    c = b.block("compare_word",loop)
    index = b.binary("int.sub.checked",c["j"],b.const(1))
    at = b.add(c["work"],b.mul(index,b.const(8)))
    left,right = b.load(c["out"],at),b.load(c["out"],at,256)
    result = b.op("select",[c["negative"],b.cmp("lt",left,right),b.cmp("gt",left,right)],"bool")
    b.branch(b.cmp("ne",left,right),"different",[result],
             "compare",[c["out"],c["work"],c["negative"],index])
    c = b.block("different",[("result","bool")])
    b.ret(c["result"])
    b.block("equal",[])
    b.ret(b.const(False,"bool"))
    b.end()


def source_text():
    b = Builder()
    b.lines[0] = "hia-asm.v1 hepta.hia.program.v9 risk53_exact512_argmax_v1"
    emit_multiply(b)
    emit_greater(b)
    emit_main(b)
    return "\n".join(b.lines)+"\n"


if __name__ == "__main__":
    Path(sys.argv[1]).write_text(source_text())
