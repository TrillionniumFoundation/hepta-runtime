// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict"
import {spawn} from "node:child_process"
import {once} from "node:events"
import {readFileSync} from "node:fs"
import {createInterface} from "node:readline"
import {fileURLToPath} from "node:url"
import {exercise} from "./session.mjs"

const [root,...extra]=process.argv.slice(2)
if (!root || extra.length) throw Error("node replay.mjs HEPTA_ROOT")
const reference=readFileSync(new URL("results.json",import.meta.url),"utf8")
const server=fileURLToPath(new URL("server.mjs",import.meta.url))
const child=spawn(process.execPath,[server,root,"stdio"],{stdio:["pipe","pipe","inherit"]})
const deadline=setTimeout(()=>child.kill(),600000)
const closed=once(child,"close")
const lines=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]()
async function response() {
  const frame=await lines.next()
  assert.ok(!frame.done,"unexpected end of stdout")
  return JSON.parse(frame.value)
}
try {
  child.stdin.write(Buffer.from([0xff,10]))
  assert.equal((await response()).error.code,-32700)
  if (!child.stdin.write("x".repeat(65537)+"\n")) await once(child.stdin,"drain")
  assert.equal((await response()).error.code,-32600)
  const report=await exercise(async (raw,notification)=>{
    const bytes=Buffer.from(raw+"\n")
    for (let at=0;at<bytes.length;at+=97)
      if (!child.stdin.write(bytes.subarray(at,at+97))) await once(child.stdin,"drain")
    return notification?null:response()
  })
  child.stdin.end()
  assert.equal((await lines.next()).done,true)
  assert.deepEqual(await closed,[0,null])
  assert.equal(JSON.stringify(report,null,2)+"\n",reference,"frozen replay")
  console.log("HIA-FLAG-AGENT",report.replies,report.outputs,report.transcript)
} finally {
  clearTimeout(deadline)
  if (child.exitCode===null && !child.killed) child.kill()
}
