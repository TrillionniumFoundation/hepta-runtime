// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Check straight-line transitions over independent values at each block entry.
// Operations are compared as terms, without optimizing either side.
const need=(ok,why)=>{if (!ok) throw new Error(why)}
const get=(map,k)=>{ need(map.has(k),"undefined "+k); return map.get(k) }
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b)
const input=(i,ty="u32")=>({ty,expr:"p"+i})
const constant=(v,ty)=>({ty,expr:"#"+Number(v)})
const predicates=["eq","ne","lt","le","gt","ge"]
const sourceOp={
  "int.add.wrap":"add","int.sub.wrap":"sub","int.mul.wrap":"mul",
  "bit.and":"and","bit.or":"or","bit.xor":"xor","bit.not":"not",
  "bool.and":"and","bool.or":"or","bool.not":"flip",
  "compare.eq":"eq","compare.ne":"ne","compare.lt":"lt","compare.le":"le",
  "compare.gt":"gt","compare.ge":"ge",select:"select"
}
function term(op,args) {
  need(typeof op==="string","operation")
  const bool=predicates.includes(op) || op==="flip" ||
    (["and","or"].includes(op) && args.every(a=>a.ty==="bool"))
  if (op==="flip" || (["and","or"].includes(op) && bool))
    need(args.every(a=>a.ty==="bool"),"boolean operands")
  else if (op==="select")
    need(args[0].ty==="bool" && args.slice(1).every(a=>a.ty==="u32"),"select operands")
  else need(args.every(a=>a.ty==="u32"),"word operands")
  return {ty:bool?"bool":"u32",expr:op+"("+args.map(a=>a.expr).join(",")+")"}
}

function sourceBlock(block) {
  const env=new Map(block.params.map((p,i)=>[p.name,input(i,p.type)]))
  const lookup=id=>get(env,id)
  for (const ins of block.ops) {
    const [dest]=ins.out
    const value=ins.op==="const"?constant(ins.attrs.value,dest.type):
      term(sourceOp[ins.op],ins.args.map(lookup))
    need(value.ty===dest.type,"Core result type")
    env.set(dest.name,value)
  }
  const t=block.term
  const edge=e=>({target:e.target,values:e.args.map(lookup)})
  if (t.op==="ret") return [{result:lookup(t.values[0])}]
  if (t.op==="jump") return [edge(t)]
  need(t.op==="branch" && lookup(t.cond).ty==="bool","Core branch")
  return [t.then,t.else].map(e=>({test:lookup(t.cond),...edge(e)}))
}

function initial(m,args) {
  const regs=new Map(), slots=new Map(), wide=new Set()
  for (let i=0;i<args.length;i++) {
    if (i<m.entry.length) {
      regs.set(m.entry[i],args[i])
      if (m.typed) wide.add(m.entry[i])
    } else {
      need(m.x86 && m.win && i<6,"stack argument")
      // After subtraction, RSP+frame is the return address. Skip 32 bytes of home space.
      slots.set(m.frame+8+32+8*(i-4),args[i])
    }
  }
  return {slots,regs,wide}
}

function read(state,r) {
  need(!state.wide.has(r),"unmasked input")
  return get(state.regs,r)
}

function symbolic(op,state) {
  const {r,kind,at}=op, {slots,regs,wide}=state
  if (kind==="arg32") {
    need(wide.delete(r),"input mask")
    return
  }
  if (kind==="store") {
    slots.set(at,read(state,r))
    return
  }
  let value
  if (kind==="load") value=get(slots,at)
  else if (kind==="const") value=constant(op.value,"u32")
  else {
    need(kind==="alu","linear step")
    value=term(op.op,op.args.map(k=>read(state,k)))
    need(op.bits===32 || value.ty==="bool","word truncation")
    if (op.also!==undefined) regs.set(op.also,value)
  }
  wide.delete(r)
  regs.set(r,value)
}

// Infer the block offsets from the physical layout. Then independently
// check every conditional destination, explicit jump, return and entry.
function prove(fn,m) {
  const {ops,base,stride}=m
  const offsets=new Map()
  for (const b of fn.blocks) {
    for (const def of b.params.concat(b.ops.flatMap(op=>op.out))) {
      need(!offsets.has(def.name),"unique SSA")
      offsets.set(def.name,base+stride*offsets.size)
    }
  }
  const blocks=new Map(fn.blocks.map(b=>[b.id,b]))
  const address=name=>get(offsets,name)
  const incoming=fn.params.map((_,i)=>input(i))
  const state=initial(m,incoming)
  let pc=0,stored=0
  while (stored<incoming.length) {
    const op=ops[pc++]
    need(op && ["arg32","load","store"].includes(op.kind),"parameter prefix")
    if (op.kind==="store") stored++
    symbolic(op,state)
  }
  const readArgs=(s,id)=>get(blocks,id).params.map(p=>get(s.slots,address(p.name)))
  need(state.wide.size===0 && same(incoming,readArgs(state,fn.entry)),"entry arguments")
  const first=fn.entry===fn.blocks[0].id
  const entry=ops[pc]
  if (!first) need(ops[pc++].kind==="jump","late entry")
  const starts=new Map(),layout=new Map()
  for (const b of fn.blocks) {
    need(pc<ops.length,"missing block")
    starts.set(b.id,ops[pc].pc)
    const rangesHere=[]
    for (let i=0;i<(b.term.op==="branch"?2:1);i++) {
      const start=pc
      while (pc<ops.length && !["jump","return"].includes(ops[pc].kind)) pc++
      need(pc<ops.length,"missing exit")
      rangesHere.push([start,pc++])
    }
    layout.set(b.id,rangesHere)
  }
  need(pc===ops.length && get(starts,fn.entry)===(first?entry.pc:entry.to),"block layout")
  const paths=[]
  for (const b of fn.blocks) {
    const expected=sourceBlock(b)
    const ranges=get(layout,b.id)
    for (let side=0;side<expected.length;side++) {
      // Fresh stack slice and no live registers at each cut, including the self edge.
      const s=initial(m,[])
      b.params.forEach((p,i)=>s.slots.set(address(p.name),input(i,p.type)))
      const [start,end]=ranges[side]
      let i=ranges[0][0], test
      while (i<end) {
        const op=ops[i++]
        if (op.kind==="zero") {
          need(!test && ranges.length===2 && i<=ranges[0][1] &&
               op.to===ops[ranges[1][0]].pc,"conditional target")
          test=read(s,op.r)
          if (side===1) i=start
        } else symbolic(op,s)
      }
      const exit=ops[end], goal=expected[side]
      need(same(goal.test,test),"branch predicate")
      if (goal.result) {
        need(exit.kind==="return" && same(read(s,exit.r),goal.result),"return value")
      } else {
        need(exit.kind==="jump" && exit.to===get(starts,goal.target),"edge target")
        need(same(readArgs(s,goal.target),goal.values),"edge values")
      }
      paths.push([b.id,side,goal])
    }
  }
  return {paths,starts,offsets}
}

export {prove,initial}
