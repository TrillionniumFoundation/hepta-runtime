// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
async function exercise(send,digest,expected,decode) {
  const need=(ok,label)=>{ if (!ok) throw Error(label) }
  let n=0
  const call=async (method,params,notification=false)=>{
    const id=notification?undefined:++n
    const r=await send(JSON.stringify({jsonrpc:"2.0",id,method,params}))
    if (notification) {
      need(r===null,"notification")
      return
    }
    need(r.id===id && r.jsonrpc==="2.0","reply ID "+id)
    return r
  }
  const run=async (name,args,fail)=>{
    const reply=await call("tools/call",{name:"hia_module_"+name,arguments:args})
    need(reply.result?.isError===!!fail,name+" reply "+n)
    const payload=JSON.parse(reply.result.content[0].text)
    if (fail) {
      need(payload.stage===fail && payload.emitted===false && !payload.object,fail)
      return
    }
    for (const {hex,record} of payload.objects??(payload.object?[payload.object]:[])) {
      need(/^(?:[a-f0-9]{2})+$/.test(hex) &&
           digest(decode(hex))===(record?.object??payload.receipt.artifactSHA256),"artifact "+n)
    }
    return payload
  }
  need((await call("tools/list")).error.code===-32002,"setup")
  const info=await call("initialize",{protocolVersion:"2025-06-18",capabilities:{},
    clientInfo:{name:"hia-module-replay",version:"1"}})
  need(info.result.serverInfo.name==="hia-scalar-modules","identity")
  await call("notifications/initialized",undefined,true)
  const list=(await call("tools/list")).result.tools.map(t=>t.name)
  need(new Set(list).size===9 && list.includes("hia_scalar_guide") && list.includes("hia_module_emit"),"catalog")
  const {example,platforms}=await run("guide",{})
  const {arguments:q,plan}=example, {source,symbol}=q
  const baseline=await run("assemble",{source,symbol})
  const {context}=baseline
  const draft=await run("suggest",q)
  need(context===draft.context && !draft.object && draft.receipt.reason==="proposal_only" &&
       draft.receipt.comparison.equal,"suggestion")
  const select={...q,context,plan}
  const checked=await run("select",select)
  const selectedSHA256=checked.receipt.artifactSHA256
  need(checked.receipt.action==="SelectCandidate" && checked.receipt.saving===672 &&
       checked.receipt.comparison.equal,"agent")
  const shared=await run("select",{...select,plan:draft.receipt.suggestion})
  need(shared.receipt.action==="SelectCandidate" && shared.receipt.saving===660,"shared")
  const emit={...select,selectedSHA256,platforms}
  const out=await run("emit",emit)
  const record=variant=>expected.records.find(r=>r.symbol===symbol && r.variant===variant)
  need(platforms.length===7 && out.objects.length===7 &&
    out.objects.every(({record:r},i)=>r.target===platforms[i] && r.proof.equal &&
      r.object===record("agent").outputs[i].object),"seven targets")
  const pair=await run("emit",{...emit,platforms:[platforms[6],platforms[0]],
    plan:draft.receipt.suggestion,selectedSHA256:shared.receipt.artifactSHA256})
  need(pair.objects.every(({record:r},j)=>r.object===record("shared").outputs[j?0:6].object),"target order")
  for (const [change,reason] of [
    [{minimumSaving:673},"below_threshold"],
    [{plan:plan.replace("w2 1","w0 1")},"counterexample"],
    [{plan:plan.replace("mul","nonsense")},"invalid_plan"]
  ]) {
    const prior=await run("select",{...select,...change})
    need(prior.object.hex===baseline.object.hex && prior.receipt.reason===reason &&
         prior.receipt.action==="KeepBaseline",reason)
    if (reason==="counterexample") {
      const c=prior.receipt.comparison.counterexample
      need(c.expected!==c.observed,"witness")
    }
  }
  await run("select",{...select,source:source.replace("call(k,k)","call(i,j)")},"stale_context")
  await run("emit",{...emit,selectedSHA256:shared.receipt.artifactSHA256},"selection_required")
  await run("emit",{...emit,minimumSaving:673},"selection_required")
  await run("assemble",{source:"invalid",symbol},"module_admission")
  const repeated={...emit,platforms:[platforms[0],platforms[0]]}
  need((await call("tools/call",{name:"hia_module_emit",arguments:repeated})).error.code===-32602,"duplicate")
  need((await run("select",select)).object.hex===checked.object.hex,"recovery")
  return {responses:n,tools:list.length,context,selectedSHA256,targets:platforms.length}
}
export {exercise}
