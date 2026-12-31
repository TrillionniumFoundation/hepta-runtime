// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {ascii} from "../hia_portable_platform/build.mjs"
import {assemble,need,equal} from "../hia_portable_platform/elf.mjs"
import {numbered} from "./promote.mjs"

const M = 1048576
function identity(ctx) {
  const src = ctx.inputs[4]
  const tools = [src,numbered(src)].map(s=>assemble(ctx.compiler,ascii(s),ctx.digest))
  const [a,b] = tools
  need(a.record.text===ctx.ref.modules.version.text && equal(a.image,b.image),"version code")
  return {named:a.record,numbered:b.record,identical:true}
}

function controls(set,load) {
  const refusals = []
  const denied = 0xffffffff
  const run = (key,input,out=1,work=4,snapshot)=>
    set.tools[key](input,out*M,100000000,work*M,true,undefined,snapshot)
  const read = i=>{
    const b = load(set.rows[i].path)
    need(set.digest(b)===set.rows[i].source,"control origin")
    return String.fromCharCode(...b)
  }
  const change = (i,left,right)=>{
    const s = read(i)
    need(s.includes(left),"anchor")
    return ascii(s.replace(left,right))
  }
  function reject(label,stage,input,out=1,work=4,want=denied) {
    const r = run(stage,input,out,work)
    need(r.n===want,"rejection "+label)
    refusals.push({label,stage,n:r.n,steps:r.steps})
  }
  reject("unknown Core op","admission",change(51,"int.add.wrap","int.bogus"),4,4,4294967280)
  reject("unknown record kind","nominal",change(41,'"record"','"unknown"'))
  reject("unknown task component kind","task",change(35,'"record"','"unknown"'))
  reject("version zero","version",change(51,"program.v1","program.v0"))
  reject("version twice","version",change(51,"standalone_test","hepta.hia.program.v2"))
  reject("missing entry","frontend",change(61,"entry(entry)","entry(foobar)"))
  reject("unknown buffer op","assembler",change(120,"buffer.load","buffer.na"),1,1)
  const valid = run("version",ascii(read(51)))
  need(valid.n===1131,"control Core")
  const core = valid.out.subarray(0,valid.n)
  reject("8 MiB output","emit",core,8,16)
  reject("8 MiB work","emit",core,32,8)
  need(run("emit",core,32,16).n===544,"ordinary emission")
  for (const [a,b] of [["const 255","const 256"],["int.add.wrap","int.nonsense"],
                       ["multiplied,one","unused,one"]]) {
    const t = run("frontend",change(61,a,b))
    need(t.n>0 && t.n<=M,"expected a rendered Core")
    reject(b,"emit",t.out.subarray(0,t.n),32,16)
    Object.assign(refusals.at(-1),{rendered_bytes:t.n,frontend_steps:t.steps})
  }
  // Differential pairing. MOVZ X0,#k in the ELF, Mach-O and COFF sections
  // must be the only changing word when the first u8 constant changes.
  const references = []
  const variants = []
  const seen = new Set()
  for (const k of [255,254,173,41]) {
    let first
    for (const i of [60,61]) {
      const source = change(i,"255",String(k))
      const r = run("route",source,4)
      need(r.n===4,"typed route")
      const f = run("frontend",source)
      need(f.n>0 && f.n<=M,"typed variant")
      const raw = f.out.slice(0,f.n)
      const l = run("emit",raw,32,16)
      need(l.n===640,"typed ELF")
      const linux = l.out.slice(0,l.n)
      const objects = []
      const locations = []
      for (let j=0;j<5;j++) {
        const w = new Uint8Array(4*M)
        w[0] = j+1
        const item = j ? run(j===4?"windows":"driver",linux,4,4,w) : l
        need(item.n===set.rows[i].sizes[j],"variant size")
        const bytes = item.out.slice(0,item.n)
        if (k===255) need(set.digest(bytes)===set.rows[i].objects[j],"baseline")
        const canon = bytes.slice()
        const v = new DataView(canon.buffer)
        let idx = -1
        for (let p=0;p<=canon.length-4;p+=4) {
          if (v.getUint32(p,true)!==0xd2800000+32*k) continue
          need(idx<0,"MOVZ X0 unique")
          idx = p
        }
        need(idx>=0,"MOVZ X0 found")
        locations.push(idx)
        v.setUint32(idx,0xd2800000,true)
        if (k===255 && i===60) references.push(canon)
        need(equal(canon,references[j]),"other bytes preserved")
        objects.push(bytes)
      }
      if (i===60) first = {raw,objects}
      else need(equal(first.raw,raw) && objects.every((o,j)=>equal(o,first.objects[j])),
                "same Core and objects for v1 and v2")
      if (i===61) {
        const digest = set.digest(ascii(objects.map(b=>set.digest(b)).join("")))
        need(!seen.has(digest),"distinct result")
        seen.add(digest)
        variants.push({k,core:set.digest(raw),locations,objects:digest})
      }
    }
  }
  return {refusals,variants}
}

function lowerBudget(set,load) {
  const row = set.rows[150]
  const raw = load(row.path)
  need(raw.length===143935 && set.digest(raw)===row.source,"large Core")
  try {
    set.tools.admission(raw,4*M,100000000,4*M,true)
  } catch (error) {
    if (error instanceof TypeError && error.message==="step limit")
      return {id:150,stage:"admission",budget:100000000,observed:error.message}
    throw error
  }
  throw Error("unexpected low-budget completion")
}

export {identity,controls,lowerBudget}
