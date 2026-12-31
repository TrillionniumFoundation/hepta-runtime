// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict"
import {spawn} from "node:child_process"
import {createHash} from "node:crypto"
import {once} from "node:events"
import {readFileSync} from "node:fs"
import {createInterface} from "node:readline"
import {fileURLToPath} from "node:url"
import {exercise} from "./agent_session.mjs"

const [root,...extra]=process.argv.slice(2)
assert.ok(root && !extra.length)
const raw=readFileSync(new URL("../hia_call_targets/results.json",import.meta.url))
const sha=x=>createHash("sha256").update(x).digest("hex")
assert.equal(sha(raw),"0ad4a10eeeef75db5b809232f0a0ac2e8a0fe8e97502dd4ea793eb3b959dabe3")
const path=fileURLToPath(new URL("../hia_scalar_agent/server.mjs",import.meta.url))
const child=spawn(process.execPath,[path,root,"modules"],{
  stdio:["pipe","pipe","inherit"],timeout:240000,killSignal:"SIGKILL"
})
const closed=once(child,"close")
const lines=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]()
try {
  async function send(line) {
    if (!child.stdin.write(line+"\n")) await once(child.stdin,"drain")
    if (!("id" in JSON.parse(line))) return null
    const reply=await lines.next()
    assert.equal(reply.done,false,"missing reply")
    return JSON.parse(reply.value)
  }
  const report=await exercise(send,sha,JSON.parse(raw),hex=>Buffer.from(hex,"hex"))
  child.stdin.end()
  assert.equal((await lines.next()).done,true)
  assert.deepEqual(await closed,[0,null])
  assert.deepEqual(report,{
    "responses": 19,
    "tools": 9,
    "context": "e218234f0d4860be1a39c63d73708bb66389b7cca6da08d4ede9f476267064eb",
    "selectedSHA256": "fac93140e3a7f9fe84eba4d3b75fa74af533d32e07b0ba5b6e246b116957a8fe",
    "targets": 7
  })
  console.log("HIA-MODULE-STDIO",JSON.stringify(report))
} finally {
  if (child.exitCode===null && child.signalCode===null) child.kill("SIGKILL")
}
