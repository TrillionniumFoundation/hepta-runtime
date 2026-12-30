// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {groups,render,join,ascii,decode} from "./render.mjs"
import {plan,wire,counts,quote} from "./core.mjs"
import {restore} from "./source.mjs"
import {selfTest,compilerImage} from "./bootstrap.mjs"
import {targetsFor,controls} from "./targets.mjs"

function need(ok,label) {
  if (!ok) throw Error(label)
}
function frontend(tool,source) {
  const raw = ascii(source)
  const result = tool(raw,2097152,100000000,131072,true)
  need(result.n>0 && result.n<=result.out.length,"frontend")
  return {steps:result.steps,core:decode(result.out.subarray(0,result.n))}
}
function roundTrip(source,first,parts,digest) {
  const spec = plan(source)
  need(first.core===wire(spec),"independent Core")
  const batches = groups(first.core,quote,wire)
  need(parts.length===batches.length,"group count")
  const text = join(parts.map(r=>r.text))
  need(text===source,"byte-identical assembly")
  const items = batches.map(({from,through,fragment},i)=>({
    from,through,core_bytes:fragment.length,assembly_bytes:parts[i].text.length,steps:parts[i].steps
  }))
  const report = {source_bytes:source.length,source:digest(ascii(source)),...counts(spec),
    core_bytes:first.core.length,core:digest(ascii(first.core)),frontend_steps:first.steps,
    groups:items,renderer_steps:items.reduce((n,x)=>n+x.steps,0),same_assembly:true}
  return {text,report}
}
function presentation(tools,source,digest) {
  const first = frontend(tools.frontend,source)
  need(first.core===wire(plan(source)),"frontend oracle")
  const parts = groups(first.core,quote,wire).map(({fragment})=>render(tools.render,fragment))
  return roundTrip(source,first,parts,digest)
}
function summary(bootstrap,report,artifacts,refusals) {
  const objects = artifacts.flatMap(r=>r.objects)
  return {emitted_code_executed:false,bootstrap,frontend:report,
    object_count:objects.length,object_bytes:objects.reduce((n,x)=>n+x.bytes,0),
    artifacts,refusals}
}

// Inputs must come from the pinned tree. This is not a compiler for arbitrary
// HIA source. The only caller choice is which checked byte array to return.
function build(data,pins,compile,digest,mode,label,target) {
  const restored = restore(data)
  for (const key of ["assembler","writer"])
    need(digest(ascii(restored[key]))===pins.restored[key],"restored "+key)
  if (mode==="image") return compilerImage(label,data,compile,ascii,digest)
  const sources = {...data,...restored}
  const tools = Object.fromEntries(["frontend","render","driver","windows","assembler","writer"]
    .map(key=>[key,compile(sources[key])]))
  const rows = data.ledger.trimEnd().split("\n").map(JSON.parse)
  const ids = {frontend:201,cli:479,cold:480}
  need(rows.length===570,"ledger")
  let captured,report
  const pick = name => {
    let text = data[name]
    if (name==="frontend") ({text,report} = presentation(tools,text,digest))
    return targetsFor(text,rows[ids[name]],tools,ascii,digest,(key,bytes)=>{
      if (mode==="object" && key===target) captured = bytes
    })
  }
  if (mode==="object") {
    need(Object.keys(ids).includes(label),"unknown input")
    pick(label)
    need(captured,"unknown target")
    return captured
  }
  need(mode==="test","unknown mode")
  const result = selfTest(data,compile,ascii,digest)
  const artifacts = Object.keys(ids).map(pick)
  return summary(result,report,artifacts,controls(tools,ascii))
}

export {build}
