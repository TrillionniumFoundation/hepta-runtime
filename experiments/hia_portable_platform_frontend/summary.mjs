// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {ascii} from "../hia_portable_platform/build.mjs"
import {need} from "../hia_portable_platform/elf.mjs"
import {targets,dispatch,selected} from "./pipeline.mjs"

function verifySources(shared,wide,matrix,rows,digest) {
  need(digest(shared)==="5f30ba62843bf920cbb7c9c440defd969f4e8da6afb13da04d46c532f4c39d19","engine")
  // Compare source text only. Never evaluate strings as JavaScript.
  const mirror = shared.split("\nconst messages = ")[0].trimEnd()
    .replace("function threeBufferProgram","function largeBuffers")
    .replace("capacity <= 8388608","capacity <= 33554432")
    .replace("budget <= 100000000","budget <= 400000000")
    .replace("workSize <= 8388608","workSize <= 16777216")
  need(mirror+"\n\nexport {largeBuffers}\n"===wide,"engine changes")
  need(digest(matrix)==="b1a4f6fad62b1fc290845f86de3e40c2c22d986cf0544370ca6b5eacda3ee077","matrix")
  const deferred = matrix.trimEnd().split("\n").map(JSON.parse)
  const covered = [1,2,3,4].flatMap(i=>dispatch[i])
  need(deferred.length===113 && covered.length===113 &&
       deferred.every(r=>covered.some(i=>rows[i].path===r.path && rows[i].source===r.source)),"113 inputs")
  const json = deferred.filter(item=>item.group==="core_json")
  const indexes = [1,2,3].flatMap(i=>dispatch[i])
  need(json.length===56 && indexes.length===56 &&
       json.every(r=>indexes.some(i=>rows[i].path===r.path && rows[i].source===r.source)),"Core set")
}

function report(set,records,checks) {
  const {rows,digest} = set
  const hashes = []
  const counts = [0,0,0,0,0]
  const sum = a=>a.reduce((x,y)=>x+y,0)
  const all = [], byRole = {}, overLimit = []
  need(records.length===selected.length && records.length===115,"record count")
  for (const [j,r] of records.entries()) {
    const i = selected[j], row = rows[i]
    need(i===r.id && r.path===row.path && r.source===row.source &&
         dispatch[r.route]?.includes(i),"source record "+j)
    counts[r.route-1]++
    need(r.outputs===digest(ascii(row.objects.join(""))),"object record "+i)
    hashes.push(...row.objects)
    for (const [name,n] of Object.entries(r.steps)) {
      const large = (name==="emit" && r.emit_input.bytes>131072) ||
        (["admission","readmit"].includes(name) && r.emit_input.bytes>131072)
      need(Number.isInteger(n) && n>0 && n<=(large ? 400000000 : 100000000),"steps")
      if (n>100000000) overLimit.push({id:i,stage:name,steps:n})
      all.push(n)
      const role = /^header|^target[123]/.test(name) ? "driver" : name==="target4" ? "windows" : name
      byRole[role] = (byRole[role]||0)+n
    }
  }
  need(counts.join()==="51,3,2,57,2" && hashes.length===575 && checks.refusals.length===12,"coverage")
  const summary = {
    targets, routes:counts, inputs:records.length, unique_sources:new Set(records.map(r=>r.source)).size,
    core_json:counts[0]+counts[1]+counts[2], canonical_checked:records.filter(r=>r.canonical).length,
    objects:hashes.length, distinct_objects:new Set(hashes).size, object_ledger:digest(ascii(hashes.join(""))),
    steps:sum(all), peak_invocation:Math.max(...all), byRole, overLimit, executed_outputs:false
  }
  return {summary,checks,records}
}

export {verifySources,report}
