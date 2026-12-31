// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// No assembler mnemonics for the five functions are synthesized here.
// Copy their actual .text less RET, changing only the register numbers
// of lanes 1..3. Non-operand fields are never subject to substitution.
const dst = [0,5,16], two = [5,16]
const fields = {
  mix:[dst,dst,two,dst], loop:[[5],dst],
  logic:[dst,dst,dst,dst,dst,dst,two,dst,two,dst,two,two,two,dst],
  late:[dst,[0,5]], edit:[dst,dst]
}
const registers = [[0,1,2],[15,16,17],[19,20,21],[22,23,24]]
function rename(word,shifts,bank) {
  let w = word
  for (const n of shifts) {
    const r = (word>>>n)&31
    if (r<3) w = (w&~(31<<n)) | (bank[r]<<n)
  }
  return w>>>0
}

function generate(items,cpp,rust) {
  const asm = [".text"]
  const C = ['#include "types.hpp"',cpp.slice(cpp.indexOf("u cc_"),cpp.lastIndexOf("}"))
    .replace(/^u cc_/gm,"static inline __attribute__((always_inline)) u local_")]
  const R = [rust.replace(/^#\[no_mangle\]\npub extern "C" fn rs_/gm,"#[inline(always)]\nfn local_"),
    "#[repr(C)] pub struct State { x:[u32;4], b:[u32;4], c:[u32;4], d:u32,e:u32,f:u32,db:u32,dc:u32 }",
    "const N:usize = 131072;", "#[repr(C)] pub struct Batch { data:[[u32;N];6] }"]
  const api = [], entries = [], checks = {}
  function start(sym) {
    asm.push(".p2align 6",".global "+sym,".type "+sym+",%function",sym+":")
  }
  function stop(sym) { asm.push("ret",".size "+sym+",.-"+sym) }
  for (const arity of [2,3,6]) {
    const args = "abcdef".slice(0,arity).split("")
    start("empty"+arity)
    stop("empty"+arity)
    C.push('extern "C" u empty'+arity+"("+args.map(()=>"u").join(",")+");")
    C.push("static inline __attribute__((always_inline)) u inline"+arity+"("+
      args.map(a=>"u "+a).join(",")+") {",
      'asm volatile("" : "+r"(a) : '+args.slice(1).map(a=>'"r"('+a+')').join(",")+");",
      "return a; }")
  }
  for (const {key,name,arity,body} of items) {
    if (fields[key].length!==body.length) throw Error("field count")
    const used = arity>=3
    const args = "abcdef".slice(0,arity).split("")
    const prefix = ["","cc_","rs_"]
    for (const p of prefix) C.push('extern "C" u '+p+name+"("+args.map(()=>"u").join(",")+");")
    function emitBody(fn,j) {
      const words = body.map((w,i)=>rename(w,fields[key][i],registers[j]))
      if (j===0 && words.some((w,i)=>w!==body[i])) throw Error("literal body")
      for (const w of words) asm.push(".inst 0x"+w.toString(16).padStart(8,"0"))
      checks[fn].bodies.push(words)
    }
    const group = []
    for (const count of [1,4]) {
      const lanes = Array.from({length:count},(_,i)=>i)
      const symbols = ["hia","cpp","rust","callH","callC","callR","empty","opaque"]
        .map(k=>k+count+"_"+name)
      group.push("{"+symbols.join(",")+"}")
      for (const f of symbols) {
        api.push('extern "C" void '+f+"(State*,u);")
        checks[f] = {bodies:[],call:null}
      }
      const fn = symbols[0]
      start(fn)
      if (count===4) asm.push("stp x19,x20,[sp,#-48]!","stp x21,x22,[sp,#16]","stp x23,x24,[sp,#32]")
      asm.push("mov x10,x0","mov w11,w1","ldr w13,[x10,#60]")
      if (used) asm.push("ldr w14,[x10,#64]")
      if (arity===6) asm.push("ldr w3,[x10,#48]","ldr w4,[x10,#52]","ldr w5,[x10,#56]")
      for (const j of lanes) {
        const [x,b,c] = registers[j]
        asm.push("ldr w"+x+",[x10,#"+(4*j)+"]","ldr w"+b+",[x10,#"+(16+4*j)+"]")
        if (used) asm.push("ldr w"+c+",[x10,#"+(32+4*j)+"]")
      }
      asm.push("1:")
      for (const j of lanes) {
        const [x,b,c] = registers[j].map(k=>"w"+k)
        asm.push("mov w12,"+x)
        emitBody(fn,j)
        asm.push("eor "+x+","+x+",w12,ror #13","add "+x+","+x+","+b,"add "+b+","+b+",w13")
        if (used) asm.push("add "+c+","+c+",w14")
      }
      asm.push("subs w11,w11,#1","b.ne 1b")
      for (const j of lanes) asm.push("str w"+registers[j][0]+",[x10,#"+(4*j)+"]")
      if (count===4) asm.push("ldp x23,x24,[sp,#32]","ldp x21,x22,[sp,#16]","ldp x19,x20,[sp],#48")
      stop(fn)
      // External ABI calls share one C++ caller per signature. The inline
      // controls expose the entire recurrence to their optimizing compiler.
      for (const k of [1,2,3,4,5,6,7]) {
        const rs = k===2, code = rs?R:C
        const callee = k<3 ? "local_"+name : k===6 ? "empty"+arity :
          k===7 ? "inline"+arity : prefix[k-3]+name
        if (k>=3 && k<=6) checks[symbols[k]].call = callee
        code.push(rs?'#[no_mangle] pub extern "C" fn '+symbols[k]+"(p:&mut State,n:u32) {":
          'extern "C" void '+symbols[k]+"(State* ptr,u n) { State& p=*ptr;")
        for (const j of lanes) for (const v of used?["x","b","c"]:["x","b"])
          code.push((rs?"let mut ":"u ")+v+j+"=p."+v+"["+j+"];")
        code.push(rs?"for _ in 0..n {":"for(u t=0;t<n;t++) {")
        for (const j of lanes) {
          const values = ["x"+j,"b"+j,"c"+j,"p.d","p.e","p.f"].slice(0,arity)
          const call = callee+"("+values.join(",")+")"
          if (rs) code.push("x"+j+"=("+call+" ^ x"+j+".rotate_right(13)).wrapping_add(b"+j+");",
                            "b"+j+"=b"+j+".wrapping_add(p.db);")
          else code.push("x"+j+"=("+call+" ^ ((x"+j+">>13)|(x"+j+"<<19)))+b"+j+";",
                         "b"+j+"+=p.db;")
          if (used) code.push(rs?"c"+j+"=c"+j+".wrapping_add(p.dc);":"c"+j+"+=p.dc;")
        }
        code.push("}")
        for (const j of lanes) code.push("p.x["+j+"]=x"+j+";")
        code.push("}")
      }
    }
    const batch = ["bulkH_","bulkC_","bulkR_"].map(s=>s+name)
    for (const f of batch) {
      api.push('extern "C" void '+f+"(const Batch*,u*);")
      checks[f] = {bodies:[],call:null}
    }
    start(batch[0])
    asm.push("mov x10,x0","mov x11,x1","movz w12,#2,lsl #16")
    const pointers = [10,13,14,15,16,17]
    for (let j=1;j<arity;j++) asm.push("add x"+pointers[j]+",x10,#"+(128*j)+",lsl #12")
    asm.push("1:")
    for (let j=0;j<arity;j++) asm.push("ldr w"+j+",[x"+pointers[j]+"],#4")
    emitBody(batch[0],0)
    asm.push("str w0,[x11],#4","subs w12,w12,#1","b.ne 1b")
    stop(batch[0])
    const op = "local_"+name+"("+args.map((_,j)=>"p.data["+j+"][i]").join(",")+")"
    C.push('extern "C" void '+batch[1]+"(const Batch* __restrict__ ptr,u* __restrict__ out) {",
           "const Batch& p=*ptr; for (u i=0;i<N;i++) out[i]="+op+"; }")
    R.push('#[no_mangle] pub extern "C" fn '+batch[2]+"(p:&Batch,out:&mut [u32;N]) {",
           "for i in 0..N { out[i]="+op+"; } }")
    entries.push('{"'+name+'",'+arity+","+group.join(",")+",{"+batch.join(",")+"}}")
  }
  asm.push('.section .note.GNU-stack,"",%progbits')
  api.push("const Test functions[]={",entries.join(",\n"),"};")
  return {"inline.S":asm.join("\n")+"\n","loops.cpp":C.join("\n")+"\n",
    "loops.rs":R.join("\n")+"\n","registry.inc":api.join("\n")+"\n",
    "check.json":JSON.stringify(checks,null,2)+"\n"}
}

export {generate}
