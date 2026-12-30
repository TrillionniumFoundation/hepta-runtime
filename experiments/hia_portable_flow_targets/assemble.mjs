// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {inspect} from "./readback.mjs"

const typed=Object.freeze(["aarch64-unknown-linux-gnu","aarch64-linux-android",
  "arm64-apple-macos13","arm64-apple-ios16.0","aarch64-pc-windows-msvc"])
const flow=Object.freeze([...typed.slice(0,4),"x86_64-unknown-linux-gnu","x86_64-pc-windows-msvc"])
const targets=Object.freeze({flow,typed})
const tags=["linux64\n","android\n","macos13\n","ios16.0\n","x86_64g\n"]
const allowed=new Set(["const","int.add.wrap","int.sub.wrap","int.mul.wrap",
  "bit.and","bit.or","bit.xor","bit.not","bool.not","bool.and","bool.or",
  "compare.eq","compare.ne","compare.lt","compare.le","compare.gt","compare.ge","select"])
const SIZE=4194304, LIMIT=36000000
const ascii=s=>Uint8Array.from(s,c=>c.charCodeAt(0))
const check=(ok,stage)=>{ if (!ok) throw new Error(stage) }

// Both families also run HIA Core admission. Bind the requested single,
// homogeneous unsigned public ABI to the Core before invoking an emitter.
function profile(raw,symbol) {
  const source=String.fromCharCode(...raw)
  const doc=JSON.parse(source), f=doc.functions?.[0]
  check(JSON.stringify(doc)===source && ["hepta.hia.program.v8","hepta.hia.program.v9"].includes(doc.schema),"Core")
  check(doc.functions?.length===1 && doc.exports?.length===1 && doc.exports[0]===symbol &&
    f.name===symbol && /^[A-Za-z][A-Za-z_0-9]{0,62}$/.test(symbol) && !["main","start"].includes(symbol),"symbol")
  check(f.effects.length===0 && f.params.length<=6 && f.params.every(p=>p.type==="u32") &&
        f.returns.length===1 && f.returns[0]==="u32","ABI")
  let defs=0,edges=0
  check(f.blocks.length>0 && f.blocks.length<=16,"blocks")
  const scalar=v=>v.type==="u32" || v.type==="bool"
  for (const b of f.blocks) {
    check(b.params.length<=12 && b.params.every(scalar),"block parameters")
    defs+=b.params.length+b.ops.length
    for (const op of b.ops) {
      check(allowed.has(op.op) && op.out.length===1 && scalar(op.out[0]),"opcode")
      if (op.op==="const") {
        const v=op.attrs.value
        check(op.out[0].type==="bool" ? typeof v==="boolean" :
              Number.isInteger(v) && v>=0 && v<=0xffffffff,"constant")
      }
    }
    const term=b.term
    if (term.op==="jump") edges+=term.args.length
    else if (term.op==="branch") edges+=term.then.args.length+term.else.args.length
    else check(term.op==="ret","terminator")
  }
  check(defs<=128 && edges<=40,"graph")
}

// The selected family is explicit. There is no fallback to another emitter.
function assemble(tools,source,family,target,symbol) {
  check(family==="typed" || family==="flow","family")
  const index=targets[family].indexOf(target)
  check(index>=0,"target")
  check(typeof source==="string" && source.length>0 && source.length<=8192 &&
        !/[^\x09\x0a\x0d\x20-\x7e]/.test(source),"source")
  const steps={}
  let raw=ascii(source)
  const call=(key,data,work)=>{
    const result=tools[key](data,SIZE,LIMIT,SIZE,true,undefined,work)
    steps[key]=(steps[key]||0)+result.steps
    return result
  }
  if (family==="typed") {
    const packet=ascii(target+"\n"+source)
    const {n}=call("driver",packet)
    check((n>>>8)===index+1 && (n&255)===target.length+1,"HIA target")
    raw=packet.slice(n&255)
  }
  const front=tools.front(raw,65536,6000000,262144,true)
  steps.front=front.steps
  check(front.n>0 && front.n<=32768,"frontend")
  const core=front.out.slice(0,front.n)
  profile(core,symbol)
  function object(key,data,work) {
    const {n,out}=call(key,data,work)
    check(n>140 && n<=32768,key)
    return out.slice(0,n)
  }
  let bytes
  if (family==="flow") {
    if (index===5) bytes=object("x64",core)
    else {
      const request=new Uint8Array(core.length+8)
      request.set(ascii(tags[index]))
      request.set(core,8)
      bytes=object("flow",request)
    }
  } else {
    check(call("admit",core).n===0,"admit")
    const linux=object("typed",core)
    inspect(linux,typed[0],symbol,family)
    if (index===0) bytes=linux
    else if (index===4) bytes=object("windows",linux)
    else {
      // Seed only the selector word read by the trusted HIA command.
      const work=new Uint8Array(SIZE)
      work[0]=index+1
      bytes=object("driver",linux,work)
    }
  }
  const {format,code}=inspect(bytes,target,symbol,family)
  return {family,target,symbol,format,code,bytes,core,steps}
}

export {targets,assemble}
