// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {decode} from "./decode.mjs"
import {prove} from "./blocks.mjs"
import {coreTrace,machineTrace} from "./numeric.mjs"

function need(ok,why) {
  if (!ok) throw new Error(why)
}

function vectors(key,arity) {
  const values=[0,1,2,15,31,32,33,255,256,65535,65536,0x7fffffff,
    0x80000000,0x80000001,0xfffffffe,0xffffffff]
  const rows=new Map()
  const add=row=>rows.set(row.join(","),row)
  if (arity===2) for (const a of values) for (const b of values) add([a,b])
  else if (key==="loop") {
    for (const [a,b] of [[0,1],[1,0],[0xffffffff,0],[0x80000000,0x7fffffff],[3,3],[17,321]]) {
      for (let i=0;i<32;i++) {
        add([a,b,i])
        add([a,b,(0xffffffe0+i)>>>0])
      }
    }
  } else {
    for (const a of values) {
      add(Array(arity).fill(a))
      for (let i=0;i<arity;i++) {
        const row=Array(arity).fill(0)
        row[i]=a
        add(row)
      }
    }
    for (let mask=0;mask<64;mask++)
      add(Array.from({length:6},(_,i)=>mask>>i&1?0xffffffff:0))
  }
  // Fixed LCG for reproduction only.
  let state=0x72a10123
  for (let i=0;i<192;i++)
    add(Array.from({length:arity},()=>state=(Math.imul(1664525,state)+1013904223)>>>0))
  return [...rows.values()]
}

// A third specification uses the mathematical intent of these five examples.
function reference(key,[a,b,c,d,e,f]) {
  if (key==="mix") return a<b?Math.imul(a,b)>>>0:(a^b)>>>0
  if (key==="late") return Math.min(a+b,0xffffffff)
  if (key==="loop") return c%2===0?a:b
  if (key==="edit") return (a*65537+b)>>>0
  if (key==="logic") {
    const flags=((d&~c)|e)>>>0, altered=(flags^f)>>>0
    const product=Math.imul(a+b,altered)>>>0
    const normal=b===c ? altered:product
    const special=a===b ? product-d>>>0:flags
    const both=(c<d || d<=e) && e>f && f>=a
    return !both && c<d ? normal:special
  }
  throw new Error(key)
}

function compare(key,fn,machines,digest) {
  const rows=vectors(key,fn.params.length)
  const routes=new Map(),branches=new Set(),rounds=new Set()
  let visits=0, transcript=digest("hia-portable-flow-semantics-v1")
  for (const args of rows) {
    const core=coreTrace(fn,args)
    need(core.result===reference(key,args),"closed specification "+key)
    let last=""
    for (const [label,v] of core.events) {
      if (label==="?") branches.add(last+":"+v)
      else {
        last=label
        visits++
      }
    }
    const trace=JSON.stringify(core)
    for (const {machine,proof} of machines) {
      const actual=machineTrace(fn,machine,proof,args)
      need(JSON.stringify(actual)===trace,"trace "+key+" "+args)
    }
    if (key==="loop") {
      const n=args[2]&31
      rounds.add(n)
      const calls=core.events.filter(e=>e[0]==="step")
      need(calls.length===n+1 && calls.every((e,i)=>
        e[1]===args[i%2] && e[2]===args[1-i%2] && e[3]===n-i),"swap invariant")
    }
    const path=core.events.map(([label,v])=>label==="?"?String(v):label).join("/")
    routes.set(path,(routes.get(path)||0)+1)
    transcript=digest(transcript+"\n"+JSON.stringify(args)+"\n"+trace)
  }
  need(branches.size===2*fn.blocks.filter(b=>b.term.op==="branch").length,"branch coverage")
  if (key==="loop") need(rounds.size===32,"round counts")
  return {vectors:rows.length,comparisons:machines.length*rows.length,
    distinct_paths:routes.size,branch_arms:[...branches].sort(),source_visits:visits,
    machine_visits:visits*machines.length,transcript}
}

// Synthetic non-executing controls. Only change fields of these exact samples.
// A witness, when provided, is evaluated in the integer model alone.
function controls(rows) {
  const out=[]
  function check(key,family,target,change,expected,args,edit) {
    const {fn,machines}=rows.find(r=>r.key===key)
    const {code,machine:m,proof}=machines.find(r=>r.family===family && r.target===target)
    const copy=code.slice()
    const pos=edit(new DataView(copy.buffer),m,proof)
    need(copy.some((v,i)=>code[i]!==v),"unchanged control")
    const altered=decode(copy,target,family)
    let failure=null
    try { prove(fn,altered) } catch (e) { failure=e.message }
    need(failure===expected,change+" expected "+expected+" got "+failure)
    const record={key,family,target,change,byte_offset:pos,failure}
    if (args) {
      const original=coreTrace(fn,args).result
      const model=machineTrace(fn,altered,proof,args).result
      need(original!==model,"control witness")
      record.witness={args,original,model}
    }
    out.push(record)
  }
  const w64="x86_64-pc-windows-msvc", wa="aarch64-pc-windows-msvc"
  check("loop","flow","x86_64-unknown-linux-gnu","mask 31 -> 30","edge values",[1,9,1],
    (v,m)=>{
      const p=m.ops.find(o=>o.kind==="const" && o.value===31).pc+1
      v.setUint32(p,30,true)
      return p
    })
  check("loop","flow","aarch64-unknown-linux-gnu","first swap load y -> x","edge values",[1,9,1],
    (v,m,proof)=>{
      const {offsets}=proof
      const p=m.ops.find(o=>o.kind==="load" && o.at===offsets.get("y")).pc
      const delta=offsets.get("x")-offsets.get("y")
      v.setUint32(p,v.getUint32(p,true)+delta*256,true)
      return p
    })
  check("logic","flow",w64,"sixth stack argument -> fifth","entry arguments",
    [0,2,3,4,5,1],(v,m)=>{
      const p=m.ops.find(o=>o.kind==="load" && o.at===632).pc+3
      v.setUint32(p,624,true)
      return p
    })
  check("mix","typed","arm64-apple-macos13","unsigned lt -> ge","branch predicate",[2,3],
    (v,m)=>{
      const p=m.ops.find(o=>o.op==="lt").pc+4
      v.setUint32(p,v.getUint32(p,true)^4096,true)
      return p
    })
  check("late","flow",w64,"entry begin -> overflow","block layout",[1,2],
    (v,m,proof)=>{
      const op=m.ops.find(o=>o.kind==="jump")
      v.setInt32(op.pc+1,proof.starts.get("overflow")-op.next,true)
      return op.pc+1
    })
  check("loop","typed",wa,"back edge -> done","edge target",null,
    (v,m,proof)=>{
      const op=m.ops.find(o=>o.kind==="jump" && o.to<o.pc)
      v.setUint32(op.pc,0x14000000|((proof.starts.get("done")-op.pc)/4 & 0x3ffffff),true)
      return op.pc
    })
  check("loop","typed",wa,"else skips first load","conditional target",null,
    (v,m)=>{
      const p=m.ops.find(o=>o.kind==="zero").pc
      v.setUint32(p,v.getUint32(p,true)+32,true)
      return p
    })
  return out
}

const edit=["hia-asm.v2 hepta.hia.program.v8 sample","exports(z)",
  "fn z(left:u32,right:u32) -> (u32) effects() entry(e)","block e(*)",
  "  factor:u32 = const 65537","  part:u32 = int.mul.wrap(left,factor)",
  "  y:u32 = int.add.wrap(part,right)","  ret(y)","end",""].join("\n")

// Rebuild v2, then bind the complete object and the actual decoded text.
// The earlier receipt also compares v1 against v2. No object bytes come from disk.
function verify(files,prior,emit,digest) {
  const keys=["mix","loop","logic","late","edit"]
  const rows=[]
  for (const key of keys) {
    const row=prior.rows.find(r=>r.key===key), source=key==="edit"?edit:files[key]
    need(row && row.outputs.length===11 && digest(source)===row.source[1],"pinned source")
    let fn=null
    const machines=[]
    for (const record of row.outputs) {
      const {family,target}=record
      const {core,bytes,code}=emit(source,family,target,row.name)
      need(digest(core)===row.core && digest(bytes)===record.object && bytes.length===record.size &&
           digest(code)===record.text && code.length===record.code_bytes,"artifact binding")
      if (!fn) fn=JSON.parse(String.fromCharCode(...core)).functions[0]
      const machine=decode(code,target,family)
      const proof=prove(fn,machine)
      if (machines.length) need(equalTerms(proof.paths,machines[0].proof.paths),"symbolic agreement")
      machines.push({family,target,code,machine,proof,object:record.object,text:record.text})
    }
    rows.push({key,fn,machines})
  }
  const samples=rows.map(({key,fn,machines})=>({
    key,export:fn.name,blocks:fn.blocks.length,transitions:machines[0].proof.paths,
    ...compare(key,fn,machines,digest),
    artifacts:machines.map(({family,target,object,text,machine,proof})=>({
      family,target,object,text,frame:machine.frame,decoded_groups:machine.ops.length,
      starts:Object.fromEntries(proof.starts)
    }))
  }))
  const failures=controls(rows)
  const sum=f=>samples.reduce((total,row)=>total+f(row),0)
  return {schema:"hia.portable.flow.semantics.v1",generated_code_executed:false,
    functions:samples.length,artifacts:sum(r=>r.artifacts.length),
    distinct_objects:new Set(samples.flatMap(r=>r.artifacts.map(a=>a.object))).size,
    block_checks:sum(r=>r.blocks*r.artifacts.length),
    path_checks:sum(r=>r.transitions.length*r.artifacts.length),
    inputs:sum(r=>r.vectors),comparisons:sum(r=>r.comparisons),
    block_visits:sum(r=>r.machine_visits),controls:failures,samples}
}

function equalTerms(a,b) {
  return JSON.stringify(a)===JSON.stringify(b)
}

export {verify}
