// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {threeBufferProgram,portableTools} from "../hia_arm64_portable/portable.mjs"
import {objectAssembler,targets} from "../hia_portable_objects/objects.mjs"
import {referenceObject} from "../hia_portable_objects/reference.mjs"
import {decode} from "../hia_portable_choice/choice.mjs"
import {budget} from "../hia_portable_choice/polynomial.mjs"
import {baseline} from "./baseline.mjs"
import {analyze,equivalence} from "./expand.mjs"
import {suggest} from "./suggest.mjs"

function commands(src) {
  const {diagnose}=portableTools(src.diagnose,src.trial)
  return {front:threeBufferProgram(src.front),admit:threeBufferProgram(src.admit),
    typed:threeBufferProgram(src.typed),diagnose,build:objectAssembler(src.shift)}
}
const target="aarch64-unknown-linux-gnu"
const same=(a,b)=>a.length===b.length && a.every((v,i)=>b[i]===v)
const need=(ok,why)=>{if(!ok)throw new Error(why)}

// Build one independently checked complete baseline. Tests can reuse it for
// several proposals. No change to a helper, caller or policy is implicit.
function prepare(tools,source,symbol,digest) {
  const base=baseline(tools,source,symbol)
  const {words,items,guard}=base.model, root=items.at(-1)
  const original={textBytes:words.length*4,objectBytes:base.bytes.length,
    maxNestedFrameBytes:4096*root.maxDepth,objectSHA256:digest(base.bytes),
    functions:items,guard,steps:base.steps}
  function choose({plan,objective,minimumSaving,inlineLimit},propose=false) {
    need(["textBytes","objectBytes","baseline"].includes(objective) &&
      Number.isSafeInteger(minimumSaving) && minimumSaving>=0 &&
      Number.isInteger(inlineLimit) && inlineLimit>=0 && inlineLimit<=4096 &&
      typeof plan==="string" && (!propose || plan===""),"request")
    const receipt={target,symbol,sourceSHA256:digest(source),coreSHA256:digest(base.core),
      original,objective,minimumSaving,inlineLimit,mode:propose?"suggest":"explicit",
      action:"KeepBaseline",artifactSHA256:original.objectSHA256,
      artifactExecution:false,speedMeasured:false}
    const keep=reason=>({receipt:{...receipt,reason},bytes:base.bytes})
    if (objective==="baseline") return keep("explicit_baseline")
    try {
      const arithmetic=budget()
      const {work,checks,paths}=analyze(base,inlineLimit,arithmetic)
      receipt.inlining={work,checks}
      if (propose) {
        plan=suggest(symbol,root.arity,paths[0].graph)
        receipt.suggestion=plan
      }
      if (plan.length>4096 || /[^\x00-\x7f]/.test(plan)) return keep("plan_size")
      receipt.planSHA256=digest(plan)
      const diag=tools.diagnose(plan)
      if (!diag.accepted) {
        const {code,line,byteColumn,advice}=diag
        receipt.diagnostic={code,line,byteColumn,advice}
        return keep("invalid_plan")
      }
      if (!plan.startsWith("HIAREG02 "+root.arity+" "+symbol+"\n")) return keep("identity")
      const {bytes,rejected}=tools.build(target,plan)
      if (rejected) return keep("object_rejected")
      const expected=referenceObject(targets.indexOf(target),symbol,diag.words.map(Number))
      if (!same(bytes,expected)) return keep("object_disagreement")
      const body=new DataView(bytes.buffer,bytes.byteOffset+64,4*diag.words.length)
      const actual=diag.words.map((_,i)=>body.getUint32(i*4,true))
      const candidate=decode(actual,root.arity,arithmetic.mul)
      receipt.candidate={words:diag.words,objectSHA256:digest(bytes),
        textBytes:body.byteLength,objectBytes:bytes.length}
      receipt.comparison=equivalence(base,paths,candidate,arithmetic.charge)
      if (!receipt.comparison.equal) return keep("counterexample")
      receipt.saving=original[objective]-receipt.candidate[objective]
      if (receipt.saving<=0 || receipt.saving<minimumSaving) return keep("below_threshold")
      if (propose) return keep("proposal_only")
      return {receipt:{...receipt,action:"SelectCandidate",reason:"equal_and_smaller",
        artifactSHA256:receipt.candidate.objectSHA256},bytes}
    } catch (e) {
      if (e instanceof RangeError && /^[a-z_]+$/.test(e.message)) return keep(e.message)
      throw e
    }
  }
  return {base,choose}
}
export {commands,prepare}
