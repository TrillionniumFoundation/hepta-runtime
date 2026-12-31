// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Local JSON-RPC with the fixed service. No external process, socket or client path.
function need(ok,reason) { if (!ok) throw Error(reason) }

function provider({create,digest}) {
  const handle=create()
  let number=0
  function rpc(method,params,notification=false) {
    const id=notification?undefined:++number
    const out=handle(JSON.stringify({jsonrpc:"2.0",id,method,params}))
    if (notification) {need(out===null,"notification");return}
    need(out?.id===id && out.jsonrpc==="2.0" && !out.error,"protocol")
    return out.result
  }
  const init=rpc("initialize",{protocolVersion:"2025-11-25",capabilities:{},
    clientInfo:{name:"offline-targets",version:"1"}})
  need(init.protocolVersion==="2025-11-25","MCP version")
  rpc("notifications/initialized",{},true)
  const names=new Set(rpc("tools/list").tools.map(tool=>tool.name))
  function call(action,args) {
    const name="hia_module_flags_"+action
    need(names.has(name),"tool")
    const result=rpc("tools/call",{name,arguments:args})
    need(result.isError===false,"tool result")
    return JSON.parse(result.content[0].text)
  }
  const guide=call("guide",{})
  return (symbol,spelling,targets)=>{
    const form=(spelling==="v1"?guide.v1:guide.samples).find(s=>s.symbol===symbol)
    need(form && targets.length && targets.every(t=>guide.platforms.includes(t)),"subject")
    const request={...form,platforms:targets,objective:"textBytes",minimumSaving:1}
    const {plan,context}=call("suggest",request)
    const proposal={...request,plan,context}
    const {receipt:choice}=call("select",proposal)
    need(choice.action==="SelectCandidate" && !choice.executed,"not selected")
    const {receipt,objects}=call("emit",{...proposal,selectedSHA256:choice.artifactSHA256})
    need(receipt.action==="SelectCandidate" && !receipt.executed &&
      receipt.artifactSHA256===choice.artifactSHA256 && receipt.sourceSHA256===digest(form.source) &&
      objects.length===targets.length && objects.every((o,i)=>o.target===targets[i]),"readback")
    return {source:form.source,receipt,objects}
  }
}
export {provider}
