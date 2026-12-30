// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Exercise a child process over actual pipes. Never load or execute its output.
import {spawnSync} from "node:child_process"
import {createHash} from "node:crypto"
import {readFileSync} from "node:fs"
import {fileURLToPath} from "node:url"
import assert from "node:assert/strict"
import {guide} from "./protocol.mjs"

const [root]=process.argv.slice(2)
assert.ok(root)
const {example:q}=guide()
const wire=[
  ["initialize",{protocolVersion:"2025-06-18",capabilities:{},clientInfo:{name:"smoke",version:"1"}}],
  ["notifications/initialized"],["tools/list"],
  ["tools/call",{name:"hia_scalar_guide",arguments:{}}],
  ["tools/call",{name:"hia_scalar_select",arguments:q}],
  ["tools/call",{name:"hia_scalar_select",arguments:{...q,objective:"objectBytes",minimumSaving:300}}],
  ["ping"]
].map(([method,params],i)=>JSON.stringify({id:i===1?undefined:i,jsonrpc:"2.0",method,params})).join("\n")+"\n"
const program=fileURLToPath(new URL("server.mjs",import.meta.url))
const child=spawnSync(process.execPath,[program,root,"stdio"],{input:wire,encoding:"utf8",timeout:180000})
assert.equal(child.error,undefined)
assert.equal(child.status,0,child.stderr)
assert.equal(child.stderr,"")
const rows=child.stdout.trimEnd().split("\n").map(s=>JSON.parse(s))
assert.deepEqual(rows.map(r=>r.id),[0,2,3,4,5,6])
const read=i=>JSON.parse(rows[i].result.content[0].text)
assert.equal(rows[1].result.tools.length,4)
assert.deepEqual(read(2).example,q)
const expected=JSON.parse(readFileSync(new URL("results.json",import.meta.url),"utf8"))
for (const i of [3,4]) {
  const {receipt,objects}=read(i), fixture=expected.calls.records[i-2]
  assert.equal(receipt.action,fixture.action)
  assert.equal(receipt.coreSHA256,fixture.core)
  assert.deepEqual(objects.map(o=>o.target),q.platforms)
  assert.deepEqual(objects.map(o=>createHash("sha256").update(Buffer.from(o.hex,"hex")).digest("hex")),fixture.objects)
}
assert.deepEqual(rows.at(-1).result,{})
console.log("MCP stdio, four targets, two decisions and eight full objects verified")
