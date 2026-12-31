// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Reuse the checked HIAREG02 parser, operand checking, and ELF/COFF writers.
// All register mapping and x86 instruction emission take place in HIA.
function joinSource(shift,extra,digest) {
  function need(ok,what) { if (!ok) throw Error(what) }
  function read(source) {
    const blocks=source.trimEnd().split(/\n(?=fn f\d+\()/)
    const defs=new Map()
    for (const b of blocks) {
      const id=/^fn f(\d+)\(/.exec(b)?.[1]
      need(id && !defs.has(+id),"function")
      defs.set(+id,b+"\n")
    }
    return defs
  }
  need(digest(shift)==="d3305ce40826059be99dd0d04f71fa4b39ac72f78483126294c641bee5ca4b49","shift")
  const head="hia-asm.v1 hepta.hia.program.v9 selfhost_exec\n"
  need(shift.startsWith(head),"module")
  const defs=read(shift.slice(head.length))
  for (const [id,body] of read(extra)) {
    need([4,6,10,11,12,13,14].includes(id),"extension")
    defs.set(id,body)
  }
  function change(id,before,after) {
    const body=defs.get(id)
    need(body.includes(before) && body.indexOf(before)===body.lastIndexOf(before),"anchor "+id)
    defs.set(id,body.replace(before,after))
  }
  change(0,"  v32:bool = compare.lt(v30,v31)",`  v521:usize = buffer.len(v21)
  v522:u64 = int.cast(v521) {"mode":"wrap"}
  v523:bool = compare.lt(v522,v31)
  v524:bool = compare.lt(v30,v31)
  v32:bool = bool.or(v523,v524)`)
  const first=defs.get(0)
  const cut=first.indexOf("\n",first.indexOf("\nblock b33(")+1)
  need(cut>0,"entry")
  defs.set(0,first.slice(0,cut+1)+`  v388:u64 = const() {"value":64}
  v389:u64 = const() {"value":48}
  v390:u64 = int.sub.wrap(v380,v389)
  v391:u64 = call(v373,v375,v381,v390,v388) {"function":"f1"}
  v392:u32 = call(v373,v374,v375,v378,v379,v390,v382,v391) {"function":"f6"}
  ret(v392)
end
`)
  // IMAGE_FILE_MACHINE_AMD64 / EM_X86_64 and a local .L label.
  change(2,'v6:u64 = const() {"value":109156}','v6:u64 = const() {"value":99940}')
  change(7,'v24:u64 = const() {"value":183}','v24:u64 = const() {"value":62}')
  change(7,'v70:u64 = const() {"value":36}','v70:u64 = const() {"value":46}')
  change(7,'v75:u64 = const() {"value":120}','v75:u64 = const() {"value":76}')
  const source=head+Array.from({length:15},(_,i)=>defs.get(i)).join("")
  need(digest(source)==="e0e496e1a3b7bf7de0c39171cd4096c9cb122794b2b3a00a4129401af88beda8","merged HIA")
  return source
}
export {joinSource}
