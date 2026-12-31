// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Independent client. This file can run alone from outside both checkouts.
import assert from "node:assert/strict"
import {readFileSync} from "node:fs"
import {resolve} from "node:path"
import {spawnSync} from "node:child_process"
import {createHash} from "node:crypto"

const [directory,...extra]=process.argv.slice(2)
if (!directory || extra.length) throw Error("node accept.mjs PACKAGE")
const entry=resolve(directory,"agent.mjs")
const digest=x=>createHash("sha256").update(x).digest("hex")
const read=path=>readFileSync(resolve(directory,path),"utf8")
function call(mode,input) {
  const child=spawnSync(process.execPath,[entry,mode],{input,encoding:"utf8",timeout:660000,
    maxBuffer:1048576,windowsHide:true})
  if (child.error) throw child.error
  assert.equal(child.status,0,child.stderr)
  return child.stdout.replaceAll("\r\n","\n")
}
const receipt=JSON.parse(call("verify"))
assert.deepEqual(receipt,{"schema":"hia.flag.package.v1","files":89,"bytes":2560985,"sha256":"ed2770cc54ce101ea6e3e7187b630a5f17c1fb6ba3aa6610a045ac80619bf5bb"})
const record=call("test")
assert.equal(digest(record),"818f8c903cd3ca46905425b85f29baff7917067255ea2248efbab312b9cf2a21")
const {cases,replies,outputs,transcript}=JSON.parse(record)
const loopback=call("replay").trim()
assert.equal(loopback,["HIA-FLAG-AGENT",replies,outputs,transcript].join(" "))

// Drive the package launcher itself over stdio. Use the context from its own
// replay and independently match every emitted object to a bound reference.
const previous=cases.find(c=>c.symbol==="flow_saturate")
const data=name=>JSON.parse(read("runtime/experiments/hia_"+name))
const q={symbol:previous.symbol,source:read("hepta/experiments/hia_portable_flow/late.hepta"),
  platforms:previous.savings.map(([target])=>target),
  objective:"textBytes",minimumSaving:1}
const proposal={...q,context:previous.context,plan:data("arm64_flags/plans.json").late}
const packet=(id,method,params)=>JSON.stringify({jsonrpc:"2.0",id,method,params})
const use=(id,op,args)=>packet(id,"tools/call",{name:"hia_module_flags_"+op,arguments:args})
const input=[
  packet(1,"initialize",{protocolVersion:"2025-11-25",capabilities:{},clientInfo:{name:"bundle",version:"1"}}),
  packet(undefined,"notifications/initialized",{}),packet(2,"tools/list"),
  use(3,"suggest",q),use(4,"select",proposal),
  use(5,"emit",{...proposal,selectedSHA256:previous.selectedSHA256}),
  use(6,"select",{...proposal,minimumSaving:999})
].join("\n")+"\n"
const repliesOut=call("stdio",input).trimEnd().split("\n").map(line=>JSON.parse(line))
assert.deepEqual(repliesOut.map(r=>r.id),[1,2,3,4,5,6])
const raw=repliesOut.map(r=>r.result)
assert.equal(raw[0].serverInfo.name,"hia-flags-agent")
assert.equal(raw[1].tools.length,15)
const [suggestion,selected,emitted]=raw.slice(2,5).map(r=>{
  assert.equal(r.isError,false)
  return JSON.parse(r.content[0].text)
})
assert.equal(suggestion.context,previous.context)
assert.equal(suggestion.plan,proposal.plan)
assert.equal(selected.receipt.action,"SelectCandidate")
assert.equal(selected.receipt.artifactSHA256,previous.selectedSHA256)
assert.equal(emitted.receipt.executed,false)
assert.deepEqual(emitted.objects.map(o=>o.target),q.platforms)
const arm=data("arm64_flags/bindings.json").cases.find(c=>c.name===q.symbol)
const x64=data("x64_flags/results.json").records.filter(r=>r.name===q.symbol)
for (const o of emitted.objects) {
  const expected=arm.objects.find(r=>r.target===o.target)?.sha256 ??
    x64.find(r=>r.target===o.target).object
  assert.equal(digest(Buffer.from(o.hex,"hex")),expected)
  assert.equal(o.sha256,expected)
}
assert.equal(raw[5].isError,true)
assert.deepEqual(JSON.parse(raw[5].content[0].text),{stage:"stale_context",emitted:false})
console.log(JSON.stringify({receipt,replies,outputs,transcript,launcherObjects:emitted.objects.length,
  staleContext:"rejected",executedObjects:0}))
