// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {witness} from "./witness.mjs"

const prefix="hia_module_flags_"
const str=maxLength=>({type:"string",maxLength})
const fail=stage=>{throw Object.assign(Error(stage),{stage})}
const hex=x=>Buffer.from(x).toString("hex")

function catalog(platforms) {
  const request={source:str(8192),symbol:str(63),
    platforms:{type:"array",items:{type:"string",enum:platforms},uniqueItems:true,minItems:1,maxItems:7},
    objective:{type:"string",enum:["textBytes","objectBytes"]},
    minimumSaving:{type:"integer",minimum:0,maximum:Number.MAX_SAFE_INTEGER}}
  const selection={...request,context:str(64),plan:str(4096)}
  const tool=(name,description,properties)=>({name:prefix+name,description,
    inputSchema:{type:"object",properties,required:Object.keys(properties),additionalProperties:false}})
  return [
    tool("guide","Discover the five verified HIA programs, targets, constraints and call sequence.",{}),
    tool("diagnose","Inspect HIAREG02 diagnostics and words. No source verification.",{plan:str(4096)}),
    tool("assemble","Return the smallest available baseline per requested target and context.",request),
    tool("suggest","Offer one fixed verified proposal. A suggestion alone never selects.",request),
    tool("select","Compare a proposal under the frozen context. Return all baselines on fallback.",selection),
    tool("emit","Recheck all choices and read back each selected object without executing it.",
      {...selection,selectedSHA256:str(64)})]
}

function baseline(fixture,target,metric) {
  const options=fixture.choices.filter(x=>x.target===target)
  if (!options.length) fail("target")
  const size=metric==="textBytes"?"code_bytes":"size"
  return options.reduce((best,x)=>x[size]<best[size]?x:best)
}
function decision(rows,metric,minimum) {
  if (!rows.length || rows.some(x=>!x.proposed)) fail("comparison")
  const checked=rows.map(item=>{
    const saving=item.original[metric]-item.proposed[metric]
    return {...item,saving,meets:saving>0 && saving>=minimum}
  })
  return {rows:checked,all:checked.every(x=>x.meets)}
}

function interfaceFor({fixtures,platforms,diagnose,digest,original,proposed,bindings}) {
  const samples=fixtures.map(f=>({symbol:f.name,source:f.sourceText,platforms,
    objective:"textBytes",minimumSaving:1}))
  const v1=samples.map((q,i)=>({...q,source:fixtures[i].alternate}))
  const guide={platforms,samples,v1,example:samples.find(s=>s.symbol==="flow_saturate"),
    steps:["Send a sample or change its ordered targets, objective or minimumSaving before suggest.",
      "Call diagnose with the proposed plan, or inspect a change before selecting.",
      "Add the context and plan from suggest to the same sample. Call select.",
      "For SelectCandidate add selectedSHA256 from receipt.artifactSHA256. Call emit.",
      "For KeepBaseline use the supplied originals. Check each object against its own SHA-256."],
    scope:"Only these five HIA functions with the exact supplied v1 or v2 inputs and their bound flag plans qualify. No unbound plan is emitted.",
    syntax:"HIAREG02 uses W0..W9, adds, sat.hs and ccmp with unsigned conditions and NZCV 0..15.",
    metric:"Compare bytes against the smallest applicable typed/flow baseline. All targets must strictly improve.",
    context:"Binds source, Core, symbol, target order, objective, threshold, pinned records and baseline identities. Not authentication.",
    model:"Reuse fixed proofs by exact identity and independently inspect each fresh object. No online solver or device timing.",
    output:"Lowercase hex. No linking, loading, execution or deployment."}
  function invoke(name,q) {
    const action=name.slice(prefix.length)
    if (action==="guide") return guide
    if (action==="diagnose") return diagnose(q.plan)
    const pinned=fixtures.find(x=>x.name===q.symbol && (x.sourceText===q.source || x.alternate===q.source))
    if (!pinned) fail("unbound_source")
    const f={...pinned,sourceText:q.source,input:digest(q.source)}
    const selected=action==="select" || action==="emit"
    const plans=q.platforms.map(t=>baseline(f,t,q.objective))
    const stamp=parts=>digest(JSON.stringify(parts))
    const context=stamp(["hia.flags.context.v1",bindings,f.name,f.input,f.core,q.objective,
      q.minimumSaving,plans.map(p=>[p.target,p.family,p.object])])
    if (selected && q.context!==context) fail("stale_context")
    const rows=plans.map(p=>({target:p.target,original:{family:p.family,objectSHA256:p.object,
      objectBytes:p.size,textBytes:p.code_bytes,textSHA256:p.text}}))
    const old=plans.map(p=>original(f,p))
    const receipt={action:"KeepBaseline",sourceSHA256:f.input,boundV2SHA256:f.source,coreSHA256:f.core,
      objective:q.objective,minimumSaving:q.minimumSaving,rows,executed:false}
    const outcome={context,receipt}
    const finish=(why,bytes=null)=>{
      receipt.reason=why
      const use=bytes!==null && selected
      const objects=use?bytes:old
      if (use) receipt.action="SelectCandidate"
      receipt.artifactSHA256=stamp(["hia.flags.bundle.v1",context,receipt.action,
        use?receipt.planSHA256:null,objects.map(x=>digest(x))])
      if (action==="emit" && (!use || q.selectedSHA256!==receipt.artifactSHA256))
        fail("selection_required")
      if (action==="assemble" || action==="emit" || (action==="select" && !use))
        outcome.objects=objects.map((b,i)=>({target:q.platforms[i],sha256:digest(b),hex:hex(b)}))
      return outcome
    }
    if (action==="assemble") return finish("requested_original")
    const plan=selected?q.plan:f.proposal
    if (!selected) outcome.plan=plan
    if (/[^\x20-\x7e\n]/.test(plan)) return finish("invalid_text")
    const report=diagnose(plan)
    receipt.planSHA256=digest(plan)
    if (!report.accepted) {outcome.diagnostic=report;return finish("invalid_plan")}
    if (!plan.startsWith("HIAREG02 "+f.arity+" "+f.name+"\n")) return finish("plan_identity")
    const words=report.words.map(Number)
    if (plan!==f.proposal || digest(plan)!==f.plan) {
      outcome.counterexample=witness(f,words)
      return finish(outcome.counterexample?"different_return":"unbound_plan")
    }
    if (JSON.stringify(f.words)!==JSON.stringify(report.words)) fail("word_binding")
    const built=rows.map(row=>{
      const {bytes,body}=proposed(f,row.target,plan,words)
      row.proposed={objectSHA256:digest(bytes),objectBytes:bytes.length,
        textSHA256:digest(body),textBytes:body.length}
      return bytes
    })
    const comparison=decision(rows,q.objective,q.minimumSaving)
    receipt.rows=comparison.rows
    if (action==="suggest") return finish("suggestion_only")
    return comparison.all?finish("all_targets_smaller",built):finish("saving_threshold")
  }
  return {catalog:catalog(platforms),invoke}
}
export {baseline,decision,interfaceFor}
