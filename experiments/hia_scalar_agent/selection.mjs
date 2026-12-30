// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {checkedChoice,specification} from "../hia_portable_choice/choice.mjs"
import {assemble,targets} from "../hia_portable_multitarget/assemble.mjs"
import {reference} from "../hia_portable_scalars/model.mjs"
import {apple} from "../hia_portable_multitarget/cases.mjs"

const equal = (a,b) => a.length===b.length && a.every((x,i)=>b[i]===x)

function validate(base,symbol) {
  const spec=specification(base,symbol)
  const model=reference(spec)
  const expected=base.target.startsWith("arm64-apple-") ? apple(symbol,model.code,base.target) : model.bytes
  if (!equal(base.code,model.code) || !equal(base.bytes,expected)) throw new Error("baseline_disagreement")
  base.frame=model.frame
  return spec
}

function service({commands,diagnose,build},digest) {
  function select(q) {
    const {source,symbol,plan,platforms,objective,minimumSaving}=q
    if (!Array.isArray(platforms) || !platforms.length || platforms.length>targets.length ||
        platforms.some(t=>!targets.includes(t)) || new Set(platforms).size!==platforms.length)
      throw new RangeError("native_target")
    if (typeof plan!=="string") throw new RangeError("plan")
    const proposals=[]
    let core
    for (const target of platforms) {
      let baseline
      function original(program,name) {
        baseline=assemble(commands,program,target,name)
        if (!core) core=baseline.core
        else if (!equal(core,baseline.core)) throw new Error("target_dependent_core")
        return baseline
      }
      const compare=checkedChoice({assemble:original,validate,diagnose,build})
      const {receipt,bytes}=compare({source,symbol,plan,objective,minimumSaving})
      proposals.push({receipt,bytes,original:baseline.bytes})
    }
    // A shared proposal takes effect only if every requested target accepts.
    const selected=proposals.every(p=>p.receipt.action==="SelectCandidate")
    const bytes=proposals.map(p=>selected?p.bytes:p.original)
    const results=proposals.map(({receipt,original},i)=>({
      local:receipt,baselineSHA256:digest(original),artifactSHA256:digest(bytes[i])
    }))
    const receipt={symbol,action:selected?"SelectCandidate":"KeepBaseline",sourceSHA256:digest(source),
      planSHA256:digest(plan),coreSHA256:digest(core),objective,minimumSaving,results}
    return {receipt,bytes}
  }
  return {select,diagnose}
}

export {service}
