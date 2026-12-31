// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {threeBufferProgram} from "../hia_arm64_portable/portable.mjs"
import {tools,checkPlans,tests} from "../hia_arm64_flags/flags.mjs"
import {linux,windows,verifyLayout} from "../hia_call_targets/x86.mjs"
import {compare} from "./model.mjs"
import {link} from "./link.mjs"

const ascii=s=>Uint8Array.from(s,c=>c.charCodeAt(0))
const need=(x,msg)=>{if(!x)throw Error(msg)}
const hex=b=>Array.from(b,n=>n.toString(16).padStart(2,"0")).join("")
function sources(src,files,lower,digest) {
  return link(src.shift,files.shiftPatch,files.extra,lower,digest)
}
function replay(src,files,source,digest) {
  const patches={shift:files.shiftPatch,diagnose:files.diagPatch}
  const paths={shift:["experiments/hia_arm64_leaf_shift/shift.hepta.inc"],
    diagnose:["experiments/hia_arm64_reg_diagnostics/diagnose.hepta.inc"]}
  const arm=tools(src,patches,paths,digest)
  const plans=JSON.parse(files.plans)
  const {cases}=checkPlans(arm,JSON.parse(files.prior),plans,digest)
  need(JSON.stringify({cases},null,2)+"\n"===files.bindings,"upstream binding")
  const raw=ascii(source)
  const result=threeBufferProgram(src.frontend)(raw,1048576,100000000,1048576,true)
  const core=result.out.slice(0,result.n)
  need(result.n===212746 && digest(core)==="41dae9f673a7ab5551067ac1dd352044e7733acb8b54fbc1133b711374b2a888","Core")
  const assembler=threeBufferProgram(source)
  const frames=[],records=[],faults=[]
  function check(plan,accepted,fixed) {
    const diag=arm.explain(plan)
    need(diag.accepted===accepted,"plan agreement")
    const [,arity,name]=plan.split("\n")[0].split(" ")
    for (const target of [linux,windows]) {
      const input=ascii(target+"\n"+plan)
      const r=assembler(input,1048576,1000000,1048576)
      need(r.rejected!==accepted,"x86 response")
      frames.push({target,name,fixed,input,rejected:r.rejected,bytes:r.bytes})
      if (!accepted) continue
      const code=verifyLayout(r.bytes,target,name)
      const words=diag.words.map(Number)
      const win=target===windows
      const model=compare(words,code,Number(arity),win)
      if (fixed) {
        records.push({key:fixed.key,name,target,source:fixed.source,core:fixed.core,plan:fixed.plan,
          object:digest(r.bytes),size:r.bytes.length,code:hex(code),length:code.length,
          state:digest(JSON.stringify(model.state)),reads:model.reads,writes:model.writes})
        const fault=(label,pos,byte)=>{
          need(pos>=0 && pos<code.length && code[pos]!==byte,"fault position")
          const copy=code.slice()
          copy[pos]=byte
          try {compare(words,copy,Number(arity),win)}
          catch (e) {faults.push({target,label,reason:e.message});return}
          throw Error("uncaught mutation "+label)
        }
        if (fixed.key==="late") {
          fault("carry polarity",code.indexOf(0x92),0x93)
          fault("saturation condition",code.indexOf(0x45),0x44)
        }
        if (fixed.key==="logic") {
          if (win) fault("fifth argument",4,48)
          const slot=code.findIndex((v,i)=>v===0x89 && code[i+1]===0x44 && code[i+2]===0x24)
          need(slot>=0,"spill")
          fault("spill extent",slot+3,0)
          const fallback=code.findIndex((v,i)=>v===0xc7 && code[i+1]===0x44)
          need(fallback>=0,"CCMP")
          fault("fallback C",fallback+4,1)
        }
      }
    }
  }
  for (const c of cases) check(plans[c.key],true,c)
  const controls=tests({explain:arm.explain,assemble(target,plan) {
    const result=arm.assemble(target,plan)
    check(plan,!result.rejected,null)
    return result
  }})
  const rejected=frames.filter(f=>f.rejected).length
  need(controls.positive===116 && controls.negative===44 && rejected===88 &&
    frames.length===330 && records.length===10 && faults.length===9,"coverage")
  return {report:{schema:"hia.x64.flags.v1",source:digest(raw),sourceBytes:raw.length,
    core:digest(core),coreBytes:core.length,armBindings:digest(files.bindings),records,controls,
    accepted:frames.length-rejected,rejected,faults,nativeRuns:0,speedMeasured:false},frames,core,steps:result.steps}
}
export {sources,replay}
