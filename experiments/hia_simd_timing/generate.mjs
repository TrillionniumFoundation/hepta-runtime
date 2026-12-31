// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
const items=[["mix",2,23],["exchange",3,23],["logic",6,55],["saturate",2,21],["z",2,21]]
function generate(cpp,rust) {
  const C=["#include <cstdint>","using u=std::uint32_t;",
    cpp.slice(cpp.indexOf("u cc_"),cpp.lastIndexOf("}"))
      .replace(/^u cc_/gm,"static inline __attribute__((always_inline)) u local_")]
  const R=[rust.replace(/^#\[no_mangle\]\npub extern "C" fn rs_/gm,"#[inline(always)]\nfn local_")]
  const api=[],entries=[]
  const args=Array.from("abcdef")
  for (const [name,arity] of items) {
    const fn="local_"+(name==="z"?"":"flow_")+name
    const symbols=["hia","cpp","rust"].map(k=>k+"_batch_"+name)
    for (const symbol of symbols)
      api.push('extern "C" void '+symbol+'(const u*,const u*,const u*,const u*,const u*,const u*,u*,wide);')
    entries.push('{"'+name+'",{'+symbols.join(",")+'}}')
    const call=fn+"("+args.slice(0,arity).map(x=>x+"[i]").join(",")+")"
    const cArgs=args.map(x=>"const u* __restrict__ "+x).join(",")
    C.push('extern "C" void '+symbols[1]+'('+cArgs+',u* __restrict__ out,std::uint64_t n) {',
           "  for (std::uint64_t i=0;i<n;i++) out[i]="+call+";","}")
    const rsArgs=args.map((x,j)=>(j<arity?x:"_"+x)+":*const u32").join(",")
    R.push('#[no_mangle] pub unsafe extern "C" fn '+symbols[2]+"("+rsArgs+",out:*mut u32,n:u64) {",
           "    let count=n as usize;")
    for (const a of args.slice(0,arity))
      R.push("    let "+a+"=core::slice::from_raw_parts("+a+",count);")
    R.push("    let out=core::slice::from_raw_parts_mut(out,count);",
           "    for i in 0..count { out[i]="+call+"; }","}")
  }
  api.push("constexpr Test functions[]={",entries.join(",\n"),"};")
  return {"loops.cpp":C.join("\n")+"\n","loops.rs":R.join("\n")+"\n",
    "registry.inc":api.join("\n")+"\n"}
}
export {items,generate}
