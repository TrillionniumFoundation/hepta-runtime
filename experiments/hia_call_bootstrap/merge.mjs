// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Merge the two reviewed HIA writers. All runtime decisions, including the
// instruction set, register map and object container, remain in HIA.
function merge(shift,x64,selector) {
  const head="hia-asm.v1 hepta.hia.program.v9 selfhost_exec\n"
  const need=ok=>{if (!ok) throw Error("merge anchor")}
  function split(src,count) {
    need(src.startsWith(head) && src.endsWith("\n"))
    const defs=src.slice(head.length,-1).split(/\n(?=fn f[0-9]+\()/)
    need(defs.length===count && defs.every((v,i)=>v.startsWith("fn f"+i+"(")))
    return defs
  }
  const a=split(shift,10), x=split(x64,15)
  for (const i of [1,3,5,8,9]) need(a[i]===x[i])
  const defs=[...a,...x.slice(10),x[4].replace("fn f4(","fn f15("),x[6].replace("fn f6(","fn f16(")]
  // Compare all bytes of the five ARM target lines including LF.
  // At b6 the input is already known to have at least 36 bytes.
  need(selector.startsWith("fn f4(") && selector.endsWith("end\n"))
  defs[4]=selector.slice(0,-1)
  function edit(id,old,replacement) {
    const body=defs[id]
    need(body.includes(old) && body.indexOf(old)===body.lastIndexOf(old))
    defs[id]=body.replace(old,replacement)
  }
  // Keep the x86 scratch check. The target parsers accept disjoint prefixes.
  const cut="  v43:u64 = call(v37) "
  need(a[0].includes(cut) && x[0].includes(cut))
  defs[0]=x[0].split(cut)[0]+a[0].slice(a[0].indexOf(cut))
  edit(0,'  v43:u64 = call(v37) {"function":"f4"}',`  v525:u64 = call(v37) {"function":"f4"}
  v526:u64 = call(v37) {"function":"f15"}
  v43:u64 = bit.or(v525,v526)`)
  const slots="v349,v350,v351,v354,v355,v356,v357,v358"
  edit(0,"b33("+slots+")","b42("+slots+")")
  edit(0,"  ret(v520)\nend",`  ret(v520)
block b42(v527:readbuf,v528:mutbuf,v529:mutbuf,v530:u64,v531:u64,v532:u64,v533:u64,v534:u64)
  v535:u64 = call(v527) {"function":"f15"}
  v536:u64 = const() {"value":0}
  v537:bool = compare.ne(v535,v536)
  branch v537 b43(v527,v528,v529,v530,v531,v532,v533,v534) b33(v527,v528,v529,v530,v531,v532,v533,v534)
block b43(v538:readbuf,v539:mutbuf,v540:mutbuf,v541:u64,v542:u64,v543:u64,v544:u64,v545:u64)
  v546:u64 = const() {"value":64}
  v547:u64 = const() {"value":48}
  v548:u64 = int.sub.wrap(v543,v547)
  v549:u64 = call(v538,v540,v544,v548,v546) {"function":"f1"}
  v550:u32 = call(v538,v539,v540,v541,v542,v548,v545,v549) {"function":"f16"}
  ret(v550)
end`)
  // COFF Machine. ELF e_machine and local symbol $x or .L.
  for (const [id,slot,arm,intel] of [[2,6,109156,99940],[7,24,183,62],[7,70,36,46],[7,75,120,76]]) {
    const line=n=>"  v"+slot+':u64 = const() {"value":'+n+"}"
    need(x[id].includes(line(intel)))
    const setup=slot<70?`  v160:u64 = call(v0) {"function":"f15"}
  v161:u64 = const() {"value":0}
  v162:bool = compare.ne(v160,v161)
`:""
    const left=slot+170,right=left+1
    edit(id,line(arm),setup+`  v${left}:u64 = const() {"value":${intel}}
  v${right}:u64 = const() {"value":${arm}}
  v${slot}:u64 = select(v162,v${left},v${right})`)
  }
  return head+defs.join("\n")+"\n"
}
export {merge}
