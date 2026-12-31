// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict"
import {readFileSync} from "node:fs"
import {createHash} from "node:crypto"
import {baseline,decision} from "./choice.mjs"
import {digest} from "./open.mjs"

const local=file=>JSON.parse(readFileSync(new URL("../hia_"+file,import.meta.url),"utf8"))
function unit() {
  const fake={choices:[{target:"a",code_bytes:12,size:73},{target:"a",code_bytes:16,size:63}]}
  assert.equal(baseline(fake,"a","textBytes").size,73)
  assert.equal(baseline(fake,"a","objectBytes").size,63)
  assert.throws(()=>baseline(fake,"b","textBytes"))
  const row=n=>Object.freeze({original:{textBytes:30},proposed:{textBytes:30-n}})
  assert.equal(decision([row(0)],"textBytes",0).all,false)
  assert.equal(decision([row(-1)],"textBytes",0).all,false)
  assert.equal(decision([row(2),row(3)],"textBytes",2).all,true)
  assert.equal(decision([row(2),row(3)],"textBytes",3).all,false)
}

async function exercise(send) {
  unit()
  const known=local("arm64_flags/bindings.json").cases
  const x86=local("x64_flags/results.json").records
  const prior=local("portable_flow_targets/results.json").rows
  const transcript=createHash("sha256")
  const cases=[],counterexamples=[],errors=[]
  let id=0,replies=0,outputs=0
  async function rpc(method,params,notification=false) {
    const key=notification?undefined:++id
    const raw=JSON.stringify({jsonrpc:"2.0",id:key,method,params})
    const out=await send(raw,notification)
    transcript.update(raw+"\n"+JSON.stringify(out)+"\n")
    if (notification) {assert.equal(out,null);return}
    assert.equal(out.id,key)
    assert.equal(out.jsonrpc,"2.0")
    replies++
    return out
  }
  async function call(name,args={},error=null) {
    const res=await rpc("tools/call",{name:"hia_module_flags_"+name,arguments:args})
    if (typeof error==="number") {
      assert.equal(res.error?.code,error)
      assert.equal(res.result,undefined)
      errors.push(error)
      return
    }
    const body=JSON.parse(res.result.content[0].text)
    assert.equal(res.result.isError,error!==null,name+" "+id+" "+(body.stage??""))
    if (error!==null) {
      assert.deepEqual(body,{stage:error,emitted:false})
      errors.push(error)
    } else return body
  }
  function checked(payload,q,approved) {
    const {receipt:r,objects}=payload
    assert.equal(r.executed,false)
    assert.equal(r.action,approved?"SelectCandidate":"KeepBaseline")
    assert.deepEqual(objects.map(o=>o.target),q.platforms)
    const f=known.find(x=>x.name===q.symbol)
    const orig=prior.find(x=>x.name===q.symbol)
    assert.equal(r.coreSHA256,f.core)
    assert.ok(orig.source.includes(digest(q.source)))
    assert.equal(r.sourceSHA256,digest(q.source))
    assert.equal(r.boundV2SHA256,f.source)
    for (const [i,o] of objects.entries()) {
      assert.match(o.hex,/^(?:[0-9a-f]{2})+$/)
      assert.equal(digest(Buffer.from(o.hex,"hex")),o.sha256)
      const choices=orig.outputs.filter(x=>x.target===o.target)
      const by=q.objective==="objectBytes"?"size":"code_bytes"
      const best=choices.sort((a,b)=>a[by]-b[by])[0]
      assert.equal(r.rows[i].original.objectSHA256,best.object)
      const expected=f.objects.find(x=>x.target===o.target)?.sha256 ??
        x86.find(x=>x.target===o.target && x.name===f.name).object
      assert.equal(o.sha256,approved?expected:best.object)
      outputs++
    }
  }
  assert.equal((await rpc("tools/list")).error.code,-32002)
  const init=await rpc("initialize",{protocolVersion:"2025-11-25",capabilities:{},
    clientInfo:{name:"flags-replay",version:"1"}})
  assert.equal(init.result.serverInfo.name,"hia-flags-agent")
  assert.equal((await rpc("tools/list")).error.code,-32002)
  await rpc("notifications/initialized",{},true)
  const names=(await rpc("tools/list")).result.tools.map(t=>t.name)
  assert.equal(names.length,15)
  assert.equal(new Set(names).size,names.length)
  for (const name of ["hia_scalar_guide","hia_module_guide"]) {
    const old=await rpc("tools/call",{name,arguments:{}})
    const {example}=JSON.parse(old.result.content[0].text)
    const {source,symbol}=example.arguments??example
    const args={source,symbol}
    if (name==="hia_scalar_guide") args.platforms=[example.platforms[0]]
    const check=await rpc("tools/call",{name:name.replace("guide","assemble"),arguments:args})
    assert.equal(check.result.isError,false)
    const decoded=JSON.parse(check.result.content[0].text)
    assert.equal(decoded.receipt.action,"KeepBaseline")
    assert.ok((decoded.object??decoded.objects[0]).hex.length>0)
  }
  const guide=await call("guide")
  assert.equal(guide.samples.length,5)
  assert.equal(guide.platforms.length,7)
  for (const [i,sample] of guide.samples.entries()) {
    const q={...sample,platforms:i%2?[...sample.platforms].reverse():sample.platforms}
    const fallback=await call("assemble",q)
    checked(fallback,q,false)
    const suggestion=await call("suggest",q)
    assert.equal(suggestion.receipt.action,"KeepBaseline")
    assert.equal(suggestion.objects,undefined)
    const {context,plan}=suggestion
    assert.equal(context,fallback.context)
    assert.equal((await call("diagnose",{plan})).accepted,true)
    const request={...q,context,plan}
    const selected=await call("select",request)
    assert.equal(selected.receipt.action,"SelectCandidate")
    assert.equal(selected.objects,undefined)
    const selectedSHA256=selected.receipt.artifactSHA256
    const emit=await call("emit",{...request,selectedSHA256})
    checked(emit,q,true)
    assert.equal(emit.receipt.artifactSHA256,selectedSHA256)
    cases.push({symbol:q.symbol,context,selectedSHA256,
      savings:emit.receipt.rows.map(x=>[x.target,x.saving])})
    const sibling={...q,source:guide.v1[i].source}
    assert.ok(sibling.source.startsWith("hia-asm.v1 "))
    const v1=await call("suggest",sibling)
    assert.notEqual(v1.context,context)
    assert.equal(v1.plan,plan)
    const second={...sibling,plan,context:v1.context}
    await call("select",{...second,context},"stale_context")
    const pick=await call("select",second)
    const repeat=await call("emit",{...second,selectedSHA256:pick.receipt.artifactSHA256})
    checked(repeat,sibling,true)
    assert.deepEqual(repeat.objects,emit.objects)
    cases.at(-1).v1Context=v1.context
    const bad=plan.replace("sel.lo w0","sel.hs w0").replace("sel.ne w0","sel.eq w0")
      .replace("adds w0 w0 w1","adds w0 w0 w0").replace(" 16\n"," 15\n")
    const refuted=await call("select",{...request,plan:bad})
    assert.equal(refuted.receipt.reason,"different_return")
    checked(refuted,q,false)
    const proof=refuted.counterexample
    assert.notEqual(proof.expected,proof.actual)
    counterexamples.push({symbol:q.symbol,...proof})
    if (q.symbol==="flow_saturate") {
      assert.deepEqual(proof,{inputs:[1,0],expected:1,actual:2})
      await call("select",{...request,platforms:[...q.platforms].reverse()},"stale_context")
      await call("select",{...request,minimumSaving:2},"stale_context")
      await call("select",{...request,context:""},"stale_context")
      await call("emit",{...request,selectedSHA256:"0".repeat(64)},"selection_required")
      await call("emit",{...request,selectedSHA256,plan:bad},"selection_required")
      const fail=async (text,reason)=>{
        const r=await call("select",{...request,plan:text})
        assert.equal(r.receipt.reason,reason)
        checked(r,q,false)
        return r
      }
      const unbound=await fail(plan.replace("adds w0 w0 w1","adds w0 w1 w0"),"unbound_plan")
      assert.equal(unbound.counterexample,null)
      await fail(plan.replace("flow_saturate","other"),"plan_identity")
      await fail(plan.replace(" w0"," Ω"),"invalid_text")
      const invalid=await fail(plan.replace("adds","add"),"invalid_plan")
      assert.equal(invalid.diagnostic.code,"condition")
      await call("suggest",{...q,source:q.source+"\n"},"unbound_source")
      await call("suggest",{...q,symbol:"bad"},"unbound_source")
      await call("suggest",{...q,platforms:[q.platforms[0],q.platforms[0]]},-32602)
      await call("assemble",{...q,sourcePath:"fixture"},-32602)
      await call("suggest",{...q,platforms:["auto"]},-32602)
      await call("suggest",{...q,minimumSaving:-1},-32602)
      await call("suggest",{...q,objective:"fastest"},-32602)
    }
  }
  const reasons=[]
  for (const q of [{...guide.example,minimumSaving:109},
      {...guide.samples.find(s=>s.symbol==="z"),objective:"objectBytes"}]) {
    const {context,plan}=await call("suggest",q)
    const low=await call("select",{...q,context,plan})
    checked(low,q,false)
    assert.equal(low.receipt.reason,"saving_threshold")
    const meets=low.receipt.rows.map(row=>row.meets)
    assert.ok(meets.includes(true) && meets.includes(false))
    reasons.push({symbol:q.symbol,objective:q.objective,minimumSaving:q.minimumSaving,meets})
  }
  assert.deepEqual((await rpc("ping")).result,{})
  return {tools:names,replies,outputs,cases,counterexamples,errors,reasons,
          transcript:transcript.digest("hex"),executedObjects:0}
}
export {exercise}
