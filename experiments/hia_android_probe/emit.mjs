// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {threeBufferProgram} from "../hia_arm64_portable/portable.mjs"
import {build} from "../hia_portable_flow_targets/build.mjs"
import {assemble} from "../hia_portable_flow_targets/assemble.mjs"
import {decode} from "../hia_portable_flow_semantics/decode.mjs"
import {prove} from "../hia_portable_flow_semantics/blocks.mjs"
import {inspectObject} from "./elf.mjs"

const profiles=[
  {id:"arm64-flow",machine:183,family:"flow",target:"aarch64-linux-android",
   ndk:"aarch64-linux-android",source:"HIA Android"},
  {id:"arm64-typed",machine:183,family:"typed",target:"aarch64-linux-android",
   ndk:"aarch64-linux-android",source:"HIA Android"},
  {id:"x64-sysv",machine:62,family:"flow",target:"x86_64-unknown-linux-gnu",
   ndk:"x86_64-linux-android",source:"HIA Linux integer ELF, Android ABI compatibility test"}
]
const need=(ok,why)=>{if(!ok)throw Error(why)}

function emit(src,rows,digest) {
  need(rows.map(r=>r.key).join(",")==="mix,loop,logic,late,edit","fixed sample list")
  const tools=build(src,digest,threeBufferProgram)
  const groups=profiles.map(p=>({...p,objects:[]}))
  const records=[]
  let controls=0
  for (const row of rows) {
    const source=src[row.key]
    need(digest(source)===row.source[1],"source")
    let terms
    for (const group of groups) {
      const {family,target,id,machine}=group
      const prior=row.outputs.find(o=>o.family===family && o.target===target)
      const {bytes,code,core}=assemble(tools,source,family,target,row.name)
      need(digest(bytes)===prior.object && digest(code)===prior.text &&
        digest(core)===row.core && bytes.length===prior.size && code.length===prior.code_bytes,"pin")
      inspectObject(bytes,machine,row.name,code)
      const model=decode(code,target,family)
      const fn=JSON.parse(String.fromCharCode(...core)).functions[0]
      const proof=prove(fn,model)
      const next=JSON.stringify(proof.paths)
      need(!terms || terms===next,"symbolic mismatch")
      terms=next
      const wrong=code.slice()
      wrong[0]^=1
      for (const [cpu,body] of [[machine===62?183:62,code],[machine,wrong]]) {
        let rejected=false
        try { inspectObject(bytes,cpu,row.name,body) }
        catch(e) { if (!e.message.startsWith("ELF ")) throw e; rejected=true }
        need(rejected,"object control")
        controls++
      }
      group.objects.push({symbol:row.name,bytes,code})
      records.push({id,symbol:row.name,source:row.source[1],core:row.core,
        bytes:prior.size,object:prior.object,body:prior.text,body_bytes:code.length,
        args:fn.params.length,stack_bytes:model.frame,groups:model.ops.length,
        blocks:fn.blocks.length,paths:proof.paths.length})
    }
  }
  return {groups,report:{schema:"hia.android.fixed.objects.v1",profiles,records,controls,
    source_to_native_claim_for_x64_android:false,linked:false,executed:false}}
}
export {emit}
