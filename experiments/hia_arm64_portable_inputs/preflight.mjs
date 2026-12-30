// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// No dependencies on Node, no network, no execution of packed images.
import {threeBufferProgram} from "./core8.mjs"
import {exercise, need} from "./fixtures.mjs"

const targets = [
  [270, "hia/native/batch_write_packer.hepta",
   "b61f0af34b4ae0e85f00ea8c666c6f21d0f90b54904b5b18d4f21fc5ce86b7f1"],
  [285, "hia/native/composition_packer.hepta",
   "60c081c08f4f1be4a2585f49ce3f6dffa1a50707df9e0b8383a0396b61589f63"],
  [540, "hia/native/sdk_request_task_registry.hepta",
   "d91c46b640728c98360069329e551386c9b7d36c1da636442989edb0ae5a1bbc"],
  [605, "hia/native/view_call_packer.hepta",
   "ae855087c6371fbdee4c1cf27b398e56a78386ec242860bcf7ad39ab0bb3cbb4"],
  [664, "hia/runtime_support/bellman_port/source/native/bellman_port_packer.hepta",
   "b7ef002d45cb528c07544fdeab350815af37f258d7ae68143f0598a852b0dc67"],
  [671, "hia/runtime_support/bellman_port/worker-source/native/bellman_worker_packer.hepta",
   "869303aaa3c92580e99e80257deab84319f8717cd24db5491c938fcb104aa97d"],
  [774, "hia/tests/hia_native/historical_public58/batch_recipe_source/native/composition_packer.hepta",
   "4367179d1c4776853d5c9542db6582b24be2c59c76ac8d1c347d6373cb297d5a"],
]
const prior = {
  hepta: "71b13076e273d9f419695dfc1b748641e13e9088",
  path: "experiments/hia_runtime_large_formats/remaining.jsonl",
  sha256: "3e7ad77bbdc61c0b6771c315fcffd92335921c782bd88962eeb06fceaadd276b",
  count: 346
}

export function verifyPrior(raw, sha256) {
  need(typeof raw === "string" && sha256(raw) === prior.sha256, "reference list digest")
  const rows = raw.trimEnd().split("\n").map(x => JSON.parse(x))
  need(rows.length === prior.count && new Set(rows.map(x => x.index)).size === prior.count,
       "reference list count")
  for (const [id,path] of targets) {
    const rec = rows.find(r => r.index === id)
    need(rec && rec.path === path && rec.group === "control-only", "reference entry " + id)
  }
}

export function preflight(readText, sha256) {
  // readText is invoked on the seven fixed paths only. sha256 accepts text or
  // Uint8Array views and returns a lower-case SHA-256 hex digest.
  const programs = new Map(), records = [], distinct = new Set(), labels = new Set()
  const roles = {positive:0, control:0, reject:0}
  const sources = targets.map(([index,path,stamp]) => {
    const s = readText(path)
    need(typeof s === "string" && sha256(s) === stamp, "source identity " + index)
    programs.set(index,threeBufferProgram(s))
    return {index,path,sha256:stamp}
  })
  function invoke(index, label, role, input, output, scratch) {
    const key = index + "/" + label
    need(!labels.has(key) && Object.hasOwn(roles,role), "case " + key)
    labels.add(key)
    const packet = sha256(input), init = sha256(scratch), start = sha256(output)
    const budget = index === 671 || index === 664 ? 40000000 : 3000000
    const observed = programs.get(index)(input,output,scratch,budget)
    need(sha256(input) === packet && sha256(scratch) === init && sha256(output) === start, "mutation")
    if (role === "positive") {
      const id = index + "/" + packet
      need(!distinct.has(id), "duplicate packet on same path")
      distinct.add(id)
    }
    roles[role]++
    records.push({index,label,role,budget,steps:observed.steps,result:observed.result,
                  size:[input.length,output.length,scratch.length], packet, start, init,
                  output:sha256(observed.output), state:sha256(observed.scratch)})
    return observed
  }
  exercise(invoke,sha256)
  const outcomes = sources.map(({index}) => {
    const rows = records.filter(r => r.index === index)
    const positives = rows.filter(r => r.role === "positive").length
    need(positives >= 2 && rows.some(r => r.role === "reject"), "insufficient cases")
    return {index, positive:positives, calls:rows.length, maxSteps:Math.max(...rows.map(r => r.steps))}
  })
  return {
    schema:"hia.portable.buffer-preflight.v1", runtime:"00beba8e0175f25f996bf0e9d11d2a1681c4911d",
    inputSourceRevision:"27536d056f1e61517b6e3a02358461c034c149f6",
    prior, nativeExecution:false, loadedPackedImages:false, nativeLedgerCredits:0,
    sources, outcomes, calls:records.length, roles, steps:records.reduce((n,r) => n+r.steps,0),
    records
  }
}
