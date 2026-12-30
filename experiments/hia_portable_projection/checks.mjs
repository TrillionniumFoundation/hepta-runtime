// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {bytes,need} from "../hia_arm64_portable_inputs/fixtures.mjs"
import {threeBufferProgram} from "../hia_arm64_portable_inputs/core8.mjs"
import {exercise,targets} from "./cases.mjs"

// Reject malformed source variants during validation only.
export function controls(read,sha) {
  const source = i => {
    const [,path,stamp]=targets.find(([n])=>n===i)
    const text=read(path)
    need(sha(text)===stamp, "source")
    return text
  }
  const front=source(535), whole=threeBufferProgram(front,"front")
  const invalid = [
    ["identity",()=>exercise(path=>read(path)+" ",sha),"pinned HIA"],
    ["profile",()=>threeBufferProgram(front,"request"),"projection source"],
    ["work-size",()=>whole(bytes(1),bytes(1),100663297,1000),"size"],
    ["loan-scope",()=>threeBufferProgram(front.replace("  _ = loan.end(v1205)\n",""),"front"),"borrow scope"],
    ["loan-copy",()=>threeBufferProgram(front.replace("  _ = buffer.copy_range(v1141,v1205,v1168,v1206,v1207)\n",""),"front"),"loan end"],
    ["loan-owner",()=>threeBufferProgram(front.replace("borrow.read(v1142)","borrow.read(v1140)"),"front"),"invalid types"],
    ["entry",()=>threeBufferProgram(source(529).replace("entry(b19)","entry(b99999)"),"protocol"),"unsupported tool source"]
  ]
  for (const [label,test,reason] of invalid) {
    let matched=false
    try { test() } catch (e) { matched=e instanceof Error && e.message.includes(reason) }
    need(matched, "control "+label)
  }
  return invalid.map(([label])=>label)
}
