// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {threeBufferProgram} from "../hia_arm64_portable/portable.mjs"
import {targets,objectAssembler} from "../hia_portable_objects/objects.mjs"
import {referenceObject} from "../hia_portable_objects/reference.mjs"
import {decode} from "../hia_portable_choice/choice.mjs"
import {budget} from "../hia_portable_choice/polynomial.mjs"
import {commands,prepare} from "../hia_call_plans/select.mjs"
import {analyze,equivalence} from "../hia_call_plans/expand.mjs"
import {joinSource} from "./join.mjs"
import {linux,windows,verifyLayout,interpret} from "./x86.mjs"
import {referenceText} from "./reference.mjs"
import {exercise} from "./cases.mjs"

const platforms=[linux,windows,...targets]
const ascii=s=>Uint8Array.from(s,c=>c.charCodeAt(0))
const need=(ok,why)=>{if(!ok)throw Error(why)}
const same=(x,y)=>x.length===y.length && x.every((b,i)=>b===y[i])

function kit(src,extra,digest) {
  const tools=commands(src)
  const source=joinSource(src.shift,extra,digest)
  const translated=tools.front(ascii(source),4194304,50000000,4194304,true)
  const core=digest(translated.out.slice(0,translated.n))
  need(translated.n===191977 && core==="c8d38459a7946ecbe0cff95af9775322c6f07e0545202115389c34b385bbe9f8","assembler Core")
  const assembler={source:digest(source),size:source.length,core,coreBytes:translated.n,
    frontSteps:translated.steps}
  const x64=threeBufferProgram(source), arm=objectAssembler(src.shift)
  function original(input) {
    const {symbol,source}=input
    const {base,choose}=prepare(tools,source,symbol,digest)
    const root=base.doc.functions.at(-1), arity=root.params.length
    function approve(plan) {
      // Reuse the Linux ARM64 decision only as an authorization to try the
      // same proposal. Never infer a size improvement on another target.
      const {receipt,bytes:accepted}=choose({...input,plan})
      need(receipt.action==="SelectCandidate" && receipt.comparison.equal,"no eligible proposal")
      const arithmetic=budget()
      const {paths}=analyze(base,input.inlineLimit,arithmetic)
      const words=receipt.candidate.words.map(Number)
      function output(target) {
        need(platforms.includes(target),"explicit target")
        const x=target===linux || target===windows
        const result=x?x64(ascii(target+"\n"+plan),4096,1000000,4096):arm(target,plan)
        need(!result.rejected,"unsupported plan or target")
        const {bytes}=result
        let code,poly,steps
        const {mul,charge}=budget()
        if (x) {
          code=verifyLayout(bytes,target,symbol)
          need(same(code,referenceText(target,plan,symbol,arity)),"x86 instruction mismatch")
          const decoded=interpret(code,target,arity,mul)
          poly=decoded.result
          steps=decoded.trace
        } else {
          const index=targets.indexOf(target)
          need(same(bytes,referenceObject(index,symbol,words)),"ARM64 object mismatch")
          if (target===targets[0]) need(same(bytes,accepted),"original choice")
          const start=target.startsWith("arm64-apple-")?320:64
          code=bytes.slice(start,start+words.length*4)
          const view=new DataView(code.buffer,code.byteOffset,code.length)
          const actual=words.map((_,i)=>view.getUint32(i*4,true))
          poly=decode(actual,arity,mul)
          steps=receipt.candidate.words
        }
        const proof=equivalence(base,paths,poly,charge)
        need(proof.equal,"target result differs")
        return {bytes,record:{target,object:digest(bytes),size:bytes.length,text:digest(code),
          textBytes:code.length,proof,steps}}
      }
      return {receipt,output}
    }
    return {approve}
  }
  return {assembler,original,x64,coreBytes:translated.out.slice(0,translated.n)}
}

function replay(tools,cases,prior,digest) {
  const records=[],objects=[]
  need(cases.length===3 && prior.rows.length===3,"fixtures")
  for (const [i,input] of cases.entries()) {
    const {symbol}=input
    const old=prior.rows[i]
    const {approve}=tools.original(input)
    need(symbol===old.symbol,"name")
    for (const variant of ["agent","shared"]) {
      const plan=variant==="agent"?input.plan:old.suggestion
      const {receipt,output}=approve(plan)
      need(receipt.sourceSHA256===old.agent.sourceSHA256 && receipt.coreSHA256===old.agent.coreSHA256 &&
        receipt.artifactSHA256===(variant==="agent"?old.agent.artifactSHA256:old.shared.objectSHA256),"binding")
      const outputs=[]
      for (const target of platforms) {
        const {bytes,record}=output(target)
        outputs.push(record)
        objects.push({symbol,variant,target,bytes})
      }
      records.push({symbol,variant,source:digest(input.source),core:receipt.coreSHA256,
        plan:digest(plan),outputs})
    }
  }
  const checks=exercise(tools.x64)
  const hashes=new Set(records.flatMap(r=>r.outputs.map(o=>o.object)))
  return {report:{schema:"hia.call.targets.v1",assembler:tools.assembler,platforms,records,
    count:objects.length,distinctObjects:hashes.size,checks,nativeRuns:0,speedMeasured:false},objects}
}
export {kit,replay,platforms}
