// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {demo} from "../hia_portable_choice/demo.mjs"

function test(req,hash) {
  const need=(ok,m)=>{if (!ok) throw Error(m)}
  let seq=0
  function send(method,params={}) {
    const id=++seq
    const result=req(JSON.stringify({jsonrpc:"2.0",id,method,params}))
    need(result.id===id && result.jsonrpc==="2.0","id")
    return result
  }
  const call=(name,args)=>send("tools/call",{name:"hia_scalar_"+name,arguments:args})
  const data=r=>{
    need(r.result && r.result.isError===false,"call")
    return JSON.parse(r.result.content[0].text)
  }
  need(req("[").error.code===-32700 && req("[]").error.code===-32600,"parse")
  need(send("tools/list").error.code===-32002,"before init")
  const init={clientInfo:{name:"offline",version:"1"},capabilities:{},protocolVersion:"2025-06-18"}
  const version=send("initialize",init).result.protocolVersion
  need(version===init.protocolVersion && send("initialize",init).error.code===-32600,"version")
  need(send("tools/list").error.code===-32002,"before ready")
  need(req(JSON.stringify({jsonrpc:"2.0",method:"notifications/initialized"}))===null,"notification")
  const catalog=send("tools/list").result.tools.map(t=>t.name)
  need(catalog.length===4 && send("unknown").error.code===-32601,"list")
  const {example:q,v1}=data(call("guide",{}))
  const {platforms,source,symbol,plan}=q
  const inputs=[{...q,platforms:[]},{...q,platforms:[platforms[0],platforms[0]]},
    {...q,platforms:["other"]},{...q,objective:"faster"},{...q,extra:1},
    {...q,minimumSaving:-1},{...q,minimumSaving:1.1},{...q,plan:"a".repeat(4097)}]
  for (const args of inputs) need(call("select",args).error.code===-32602,"schema")
  const fail=call("assemble",{platforms,source:"bad",symbol})
  need(fail.result.isError && !JSON.parse(fail.result.content[0].text).emitted,"source")
  const d=data(call("diagnose",{plan}))
  need(d.accepted && !d.sourceEquivalence,"advice")
  const bad=plan.replace("w1","w8")
  need(!data(call("diagnose",{plan:bad})).accepted,"register")
  const records=[]
  function checked(label,r,action) {
    const {receipt,objects}=data(r)
    need(receipt.action===action && objects.length===receipt.results.length,label)
    const sizes=[]
    for (const [i,o] of objects.entries()) {
      const s=receipt.results[i]
      need(o.target===s.local.target && /^(?:[0-9a-f]{2})+$/.test(o.hex),"object")
      const b=Uint8Array.from(o.hex.match(/../g),x=>parseInt(x,16))
      need(hash(b)===s.artifactSHA256,"object digest")
      need((s.baselineSHA256===s.artifactSHA256)===(action==="KeepBaseline"),"policy")
      sizes.push(b.length)
    }
    records.push({label,action,core:receipt.coreSHA256,sizes,objects:receipt.results.map(r=>r.artifactSHA256)})
    return receipt
  }
  const base=checked("ordinary",call("assemble",{platforms,source,symbol}),"KeepBaseline")
  const best=checked("candidate",call("select",q),"SelectCandidate")
  need(best.coreSHA256===base.coreSHA256 && best.results.every((r,i)=>r.local.saving===248 &&
    r.baselineSHA256===base.results[i].artifactSHA256 && r.local.candidate.words.join()===d.words.join()),"pair")
  const mixed=checked("mixed",call("select",{...q,source:v1,objective:"objectBytes",minimumSaving:300}),"KeepBaseline")
  need(mixed.coreSHA256===base.coreSHA256 && mixed.results.every((r,i)=>
    r.local.saving===(i<2?320:248) && r.artifactSHA256===base.results[i].artifactSHA256),"mixed")
  checked("elf",call("select",{...q,platforms:platforms.slice(0,2),objective:"objectBytes",minimumSaving:300}),"SelectCandidate")
  const wrong=checked("counter",call("select",{...q,plan:plan.replace(" 10\n"," 11\n")}),"KeepBaseline")
  need(wrong.results.every(r=>r.local.comparison.counterexample.observed===11),"counter")
  const invalid=checked("invalid",call("select",{...q,plan:bad}),"KeepBaseline")
  need(invalid.results.every(r=>r.local.reason==="invalid_plan"),"invalid")
  for (const name of ["double","dot","carry"]) {
    const spec=demo(2,name)
    checked(name,call("select",{...spec,platforms:platforms.slice().reverse()}),"SelectCandidate")
  }
  const again=checked("recovery",call("select",q),"SelectCandidate")
  need(JSON.stringify(again)===JSON.stringify(best),"recovery")
  need(send("ping").result!==undefined,"ping")
  return {version,catalog,requests:seq,schemaErrors:inputs.length,platforms,records}
}
export {test}
