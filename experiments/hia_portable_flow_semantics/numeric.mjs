// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {initial} from "./blocks.mjs"

function need(ok,why) {
  if (!ok) throw new Error(why)
}

// The Core interpreter uses unsigned Numbers. All incoming words are 32 bits.
function coreOp(op,[a,b,c],attrs) {
  switch (op) {
    case "const": return Number(attrs.value)
    case "int.add.wrap": return a+b>>>0
    case "int.sub.wrap": return a-b>>>0
    case "int.mul.wrap": return Math.imul(a,b)>>>0
    case "bit.and": return (a&b)>>>0
    case "bit.or": return (a|b)>>>0
    case "bit.xor": return (a^b)>>>0
    case "bit.not": return ~a>>>0
    case "bool.not": return +!a
    case "bool.and": return +(a && b)
    case "bool.or": return +(a || b)
    case "compare.eq": return +(a===b)
    case "compare.ne": return +(a!==b)
    case "compare.lt": return +(a<b)
    case "compare.le": return +(a<=b)
    case "compare.gt": return +(a>b)
    case "compare.ge": return +(a>=b)
    case "select": return a?b:c
    default: throw new Error(op)
  }
}

function coreTrace(fn,args) {
  const blocks=new Map(fn.blocks.map(b=>[b.id,b]))
  const events=[]
  let id=fn.entry
  for (let i=0;i<64;i++) {
    const block=blocks.get(id)
    need(block && block.params.length===args.length,"edge")
    events.push([id,...args])
    const values=new Map(block.params.map(({name},i)=>[name,args[i]]))
    const read=name=>{need(values.has(name),"Core operand");return values.get(name)}
    for (const ins of block.ops)
      values.set(ins.out[0].name,coreOp(ins.op,ins.args.map(read),ins.attrs))
    let edge=block.term
    if (edge.op==="ret") return {events,result:read(edge.values[0])}
    if (edge.op==="branch") {
      const test=read(edge.cond)
      need(test===0 || test===1,"Core bool")
      events.push(["?",test])
      edge=test ? edge.then : edge.else
    }
    // Read every edge argument under the original binding before re-entry.
    args=edge.args.map(read)
    id=edge.target
  }
  throw new Error("Core step cap")
}

// Machine operations are word-level BigInt expressions. The decoder checks
// masks and both the flag producer and consumer of every conditional idiom.
function alu(op,[a,b,c]) {
  switch (op) {
    case "add": return a+b
    case "sub": return a-b
    case "mul": return a*b
    case "and": return a&b
    case "or": return a|b
    case "xor": return a^b
    case "not": return ~a
    case "flip": return a^1n
    case "eq": return BigInt(a===b)
    case "ne": return BigInt(a!==b)
    case "lt": return BigInt(a<b)
    case "le": return BigInt(a<=b)
    case "gt": return BigInt(a>b)
    case "ge": return BigInt(a>=b)
    case "select": return a===0n?c:b
    default: throw new Error(op)
  }
}

function machineTrace(fn,m,proof,inputs) {
  const high=0xa55a030300000000n
  const state=initial(m,inputs.map(a=>BigInt(a)|(m.typed?high:0n)))
  const {regs,slots}=state
  const read=r=>{need(regs.has(r),"register");return regs.get(r)}
  const load=k=>{need(slots.has(k),"memory");return slots.get(k)}
  const labels=new Map(fn.blocks.map(b=>[proof.starts.get(b.id),b]))
  const events=[]
  let pc=m.ops[0].pc
  for (let i=0;i<4096;i++) {
    const block=labels.get(pc)
    if (block) events.push([block.id,...block.params.map(p=>Number(load(proof.offsets.get(p.name))))])
    const op=m.ops[m.at.get(pc)]
    need(op,"PC")
    let next=op.next
    const {r,at}=op
    switch (op.kind) {
      case "arg32": regs.set(r,BigInt.asUintN(32,read(r))); break
      case "const": regs.set(r,BigInt(op.value)); break
      case "load": regs.set(r,load(at)); break
      case "store": slots.set(at,read(r)); break
      case "alu": {
        const word=BigInt.asUintN(op.bits,alu(op.op,op.args.map(read)))
        regs.set(r,word)
        if (op.also!==undefined) regs.set(op.also,word)
        break
      }
      case "jump": next=op.to; break
      case "zero": {
        const cond=read(r)!==0n
        events.push(["?",Number(cond)])
        if (!cond) next=op.to
        break
      }
      case "return": return {events,result:Number(read(r))}
      default: throw new Error(op.kind)
    }
    pc=next
  }
  throw new Error("machine step cap")
}

export {coreTrace,machineTrace}
