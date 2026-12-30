// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {objectAssembler,targets} from "../hia_portable_objects/objects.mjs"
import {referenceObject} from "../hia_portable_objects/reference.mjs"
import {threeBufferProgram,portableTools} from "../hia_arm64_portable/portable.mjs"
import {build} from "../hia_portable_flow_targets/build.mjs"
import {assemble} from "../hia_portable_flow_targets/assemble.mjs"

// Only the five known source files and plans enter this replay.
function checkedPlans(files,prior,proposals,sha) {
  const programs=build(files,sha,threeBufferProgram)
  const {diagnose}=portableTools(files.diagnose,files.trial)
  const write=objectAssembler(files.shift)
  const cases=[],payloads=[],controls=[]
  const equal=(a,b)=>a.length===b.length && a.every((x,i)=>b[i]===x)
  function need(ok,label) { if (!ok) throw Error(label) }
  need(prior.rows.length===5,"fixtures")
  for (const row of prior.rows) {
    const {name,key}=row
    const source=files[key],plan=proposals[key]
    need(sha(source)===row.source[1],"v2 text")
    const original=assemble(programs,source,"typed",targets[0],name)
    need(sha(original.core)===row.core && sha(original.bytes)===row.outputs.find(
      x=>x.family==="typed" && x.target===targets[0]).object,"original")
    const flow=assemble(programs,source,"flow",targets[0],name)
    need(sha(flow.core)===row.core && sha(flow.bytes)===row.outputs.find(
      x=>x.family==="flow" && x.target===targets[0]).object,"flow")
    controls.push({name,typed:original.bytes,flow:flow.bytes})
    const core=JSON.parse(String.fromCharCode(...original.core))
    const arity=core.functions[0].params.length
    need(plan.startsWith("HIAREG02 "+arity+" "+name+"\n"),"identity")
    const diag=diagnose(plan)
    need(diag.accepted,"plan")
    const words=diag.words.map(Number), objects=[]
    for (const [i,target] of targets.entries()) {
      const {bytes,rejected}=write(target,plan)
      need(!rejected && equal(bytes,referenceObject(i,name,words)),"object bytes")
      const offset=i===2||i===3?320:64
      const code=bytes.slice(offset,offset+4*words.length)
      const view=new DataView(code.buffer)
      need(words.every((w,j)=>w===view.getUint32(j*4,true)),"word readback")
      const baseline=row.outputs.filter(x=>x.target===target)
      const sizes=Object.fromEntries(baseline.map(x=>[x.family,x.code_bytes]))
      need(baseline.length>0 && baseline.every(x=>x.code_bytes>code.length),"fixture regression")
      objects.push({target,bytes:bytes.length,sha256:sha(bytes),offset,text:sha(code),sizes})
      payloads.push({target,name,bytes})
    }
    cases.push({key,name,arity,source:sha(source),plan:sha(plan),core:row.core,
      program:core.functions[0],words:diag.words,objects})
  }
  return {report:{cases},payloads,controls}
}

export {checkedPlans}
