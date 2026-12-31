// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {inspectCore,checkObject} from "./baseline.mjs"
import {prepare} from "./select.mjs"
import {concrete} from "./expand.mjs"
import {budget,evaluate} from "../hia_portable_choice/polynomial.mjs"
import {decode} from "../hia_portable_choice/choice.mjs"

const need=(ok,why)=>{if(!ok) throw Error(why)}
const same=(a,b)=>a.length===b.length && a.every((c,i)=>c===b[i])
function expected(symbol,[a,b,c,d,e,f]) {
  const s=(a+b)>>>0
  if (symbol==="score") return (5*Math.imul(s,s)+2*Math.imul(s,c))>>>0
  if (symbol==="combine") return (Math.imul(Math.imul(a-b,c-d),2*(e-f))+1)>>>0
  if (symbol==="weight") return Math.imul(a,b)>>>0
  throw Error("unknown example")
}
function numbers(symbol,base,proposals) {
  const f=base.doc.functions.at(-1), n=f.params.length
  const candidates=proposals.map(r=>decode(r.candidate.words.map(Number),n,budget().mul))
  let state=0xd61f348a
  const draw=()=>state=(Math.imul(1664525,state)+1013904223)>>>0
  const edges=[0,1,2,3,31,0x7fffffff,0x80000000,0xffffffff]
  let checksum=0
  for (let j=0;j<2048;j++) {
    const v=Array.from({length:n},draw)
    if (j<64) {v[0]=edges[j%8];v[1]=edges[j>>>3]}
    if (j>=64 && j%4===0) v[1]=v[0]
    const value=expected(symbol,v)
    need(concrete(base.doc,f,v)===value,"numeric source")
    for (const poly of candidates) need(evaluate(poly,v)===value,"numeric plan")
    checksum=(Math.imul(checksum,65599)+value)>>>0
  }
  return {inputs:2048,planComparisons:candidates.length*2048,checksum}
}

function replay(tools,cases,digest) {
  const rows=[],controls=[],objects=[]
  const rejects=(label,fn,why)=>{
    let issue
    try {fn()} catch (e) {issue=e.message}
    need(issue===why,label+" got "+issue)
    controls.push({label,issue})
  }
  function keep(label,job,request,reason) {
    const {receipt,bytes}=job.choose(request)
    need(receipt.action==="KeepBaseline" && receipt.reason===reason &&
         same(bytes,job.base.bytes) && digest(bytes)===receipt.artifactSHA256,
         label+" got "+receipt.reason)
    controls.push({label,reason,baseline:receipt.artifactSHA256,plan:digest(request.plan),
      witness:receipt.comparison?.counterexample})
    return receipt.comparison?.counterexample
  }
  need(cases.map(q=>q.symbol).join(",")==="score,combine,weight","fixture identity")
  for (const q of cases) {
    const {symbol,source,plan}=q
    const job=prepare(tools,source,symbol,digest)
    const {base,choose}=job
    const agent=choose(q)
    need(agent.receipt.action==="SelectCandidate","agent plan")
    const work=agent.receipt.inlining.work
    const offered=choose({...q,plan:""},true)
    need(offered.receipt.reason==="proposal_only" && same(offered.bytes,base.bytes),"proposal only")
    const proposal=offered.receipt.suggestion
    const shared=choose({...q,plan:proposal,inlineLimit:work})
    need(shared.receipt.action==="SelectCandidate" &&
      shared.receipt.candidate.objectSHA256===offered.receipt.candidate.objectSHA256,"explicit CSE")
    rows.push({symbol,agent:agent.receipt,suggestion:proposal,shared:shared.receipt.candidate,
      numeric:numbers(symbol,base,[agent.receipt,shared.receipt])})
    objects.push({symbol,original:base.bytes,agent:agent.bytes,shared:shared.bytes})
    keep(symbol+"-budget",job,{...q,inlineLimit:work-1},"inline_limit")
    keep(symbol+"-threshold",job,{...q,minimumSaving:agent.receipt.saving+1},"below_threshold")
    keep(symbol+"-baseline",job,{...q,objective:"baseline"},"explicit_baseline")
    const bad=plan.replace("ret\n","add.i w0 w0 1\nret\n")
    const witness=keep(symbol+"-plus-one",job,{...q,plan:bad},"counterexample")
    if (symbol==="score") {
      need(witness.inputs[0]!==witness.inputs[1],"off diagonal")
      keep("wrong-argument",job,{...q,plan:plan.replace("w2 1","w0 1")},"counterexample")
      keep("wrong-export",job,{...q,plan:plan.replace("score","helper")},"identity")
      keep("invalid-plan",job,{...q,plan:plan.replace("mul","nonsense")},"invalid_plan")
      keep("degree",job,{...q,plan:"HIAREG02 3 score\n"+"mul w0 w0 w0\n".repeat(6)+"ret\n"},
        "expression_limit")
      const altered=source.replace("call(k,k)","call(i,j)")
      const changed=prepare(tools,altered,symbol,digest)
      const w=keep("only-equal-edge",changed,{...q,source:altered},"counterexample")
      need(w.inputs[0]===w.inputs[1],"diagonal")
      for (const [name,pos] of [
        ["helper-instruction",64+32],["BL-target",64+base.model.items.at(-1).calls[0].from],
        ["edge-transfer",64+48],["export-binding",Math.ceil((64+4*base.model.words.length)/8)*8+24*3+4]
      ]) {
        const wrong=base.bytes.slice()
        wrong[pos]^=1
        rejects(name,()=>checkObject(base.model,wrong),"baseline byte disagreement")
      }
      const mutate=(label,change,why)=>{
        const copy=JSON.parse(JSON.stringify(base.doc))
        change(copy.functions)
        rejects(label,()=>inspectCore(copy,symbol),why)
      }
      mutate("recursive",fs=>{fs[1].blocks[0].ops[0].attrs.function="delta"},"prior callee")
      mutate("cycle",fs=>{fs[0].blocks[0].term.target="e"},"forward edge")
      mutate("effect",fs=>{fs[1].effects=["trap"]},"pure signature")
      mutate("nonparameter-guard",fs=>{fs[2].blocks[0].ops.at(-1).args[0]="a"},"guard")
    } else if (symbol==="weight") {
      const altered=source.replace("1073741824","536870912")
      const changed=prepare(tools,altered,symbol,digest)
      const w=keep("two-variable-residue",changed,{...q,source:altered},"counterexample")
      need(w.inputs.join(",")==="2,2","finite differences")
    } else {
      keep("reversed-parameters",job,{...q,plan:plan.replace("w4 w4 w5","w4 w5 w4")},"counterexample")
    }
  }
  const report={schema:"hia.interprocedural.u32.v1",rows,controls,
    functions:rows.reduce((n,r)=>n+r.agent.original.functions.length,0),
    numeric:rows.reduce((n,r)=>n+r.numeric.planComparisons,0),
    nativeRuns:0,timings:null}
  return {report,objects}
}
export {replay}
