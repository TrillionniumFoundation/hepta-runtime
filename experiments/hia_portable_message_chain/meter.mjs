// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Recompute the original 63 cases, counting function entries separately.
// The host VM charges one extra tick at every invocation, including f0.
import {threeBufferProgram} from "../hia_arm64_portable_inputs/core8.mjs"
import {exercise, need} from "../hia_arm64_portable_inputs/fixtures.mjs"

const previous = "experiments/hia_arm64_portable_inputs/"

export function meter(read, sha, observe) {
  const summary = read(previous+"summary.json")
  need(sha(summary) === "a4e1202f52195b0488f963fac7a38273a3e8d79d12d28a0e4dcadb17d5edab1b", "summary identity")
  const meta = JSON.parse(summary), source = read(previous+"receipts.jsonl")
  need(sha(source) === meta.receiptsSHA256, "prior receipts")
  const expected = source.trimEnd().split("\n").map(line => JSON.parse(line))
  const programs = new Map(), records = []
  for (const {index,path,sha256} of meta.sources) {
    const text = read(path)
    need(sha(text) === sha256, "pinned source")
    programs.set(index,threeBufferProgram(text))
  }
  function invoke(index,label,role,input,output,scratch) {
    const prior = expected[records.length]
    const budget = index === 664 || index === 671 ? 40000000 : 3000000
    need(prior.index === index && prior.label === label && prior.role === role &&
         prior.budget === budget && prior.packet === sha(input) &&
         prior.start === sha(output) && prior.init === sha(scratch), "fixture")
    const r = programs.get(index)(input,output,scratch,budget)
    need(prior.steps === r.steps && prior.result === r.result && prior.output === sha(r.output) &&
         prior.state === sha(r.scratch), "prior behavior")
    if (observe) observe(prior,input,output,scratch,r)
    records.push({index,label,steps:r.steps,entries:r.entries,vm:r.steps+r.entries})
    return r
  }
  exercise(invoke,sha)
  need(records.length === expected.length, "case count")
  return records
}

export function compareNative(raw, records, sha) {
  need(sha(raw) === "90f7af39f3a6ce8ed81a7bf76fd53f0ebf6bea22b545ff0a66672af0bde915e8",
       "native record identity")
  const remaining = new Map(records.map(r => [r.index+"/"+r.label,r]))
  need(remaining.size === 63, "meter cases")
  for (const row of raw.trimEnd().split("\n").map(line => JSON.parse(line))) {
    for (const check of row.checks) {
      const key = row.index+"/"+check.case
      const r = remaining.get(key)
      need(r && check.portable_steps === r.steps && check.steps === r.vm, "meter mismatch "+key)
      remaining.delete(key)
    }
  }
  need(remaining.size === 0, "missing case")
}
