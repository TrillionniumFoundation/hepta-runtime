// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
function replay(data, portableTools, pairedWire) {
  const assert = (test, reason = "replay mismatch") => { if (!test) throw new Error(reason) }
  const tools = portableTools(data.diagnose,data.trial)
  const report = {host:"ECMAScript with BigInt", diagnosticPlans:0, wordMatches:0, targetBindings:0,
    diagnostics:0, boundaries:0, timingChecks:0, nativeCounters:0, selected:0, held:0, distinctPlans:0,
    maximumSteps:{diagnose:0,trial:0}, artifactExecution:false, selections:[]}
  const all = new Set()
  const {bindings} = data.proofs
  const frame = Object.values(data.frame.bindings)
  const target = "arm64-apple-macos13"
  const names = data.quad.names
  assert(data.quad.cpu === "Apple M5" && data.quad.os === "26.6.2" && data.quad.count === 262144)
  assert(names.length === 16 && new Set(names).size === 16)
  const expected = {prior:data.prior, new:data.next}
  for (const [mode,plans] of Object.entries(expected)) {
    assert(Object.keys(plans).length === names.length)
    for (const name of names) {
      const plan = plans[name]
      const theorem = bindings[mode+"_"+name]
      const receipt = tools.diagnose(plan)
      assert(receipt.accepted && plan.split("\n")[0] === "HIAREG02 2 "+name)
      assert(receipt.words.length === theorem.words.length)
      assert(receipt.words.every((w,i) => Number(w) === Number(theorem.words[i])),name)
      const row = frame.find(r => r.export === name && r.plan === theorem.schedule)
      assert(row && row.words === receipt.words.length && row.arity === 2)
      assert(data.frame.targets.length === 5 && row.targets.length === 5)
      for (const [i,abi] of data.frame.targets.entries()) {
        const info = theorem.targets[abi]
        assert(info.object === row.targets[i][1] && info.text_offset === row.targets[i][0])
        report.targetBindings++
      }
      report.maximumSteps.diagnose = Math.max(report.maximumSteps.diagnose,receipt.steps)
      report.diagnosticPlans++
      report.wordMatches += receipt.words.length
      all.add(plan)
    }
  }
  report.distinctPlans = all.size
  const h = "HIAREG02 2 sum\n"
  const end = "ret\n"
  function error(source,code,offset) {
    const got = tools.diagnose(source)
    assert(!got.accepted && got.id === code && got.byteOffset === offset && !got.words,source.slice(0,80))
    const lines = source.slice(0,offset).split("\n")
    assert(got.line === lines.length && got.byteColumn === lines[lines.length-1].length+1)
    report.diagnostics++
  }
  error("x",1,0)
  error(h+end+"x".repeat(4097),1,0)
  error("_"+h.slice(1)+end,2,0)
  error(h.replace(" 2 "," 7 ")+end,3,9)
  error(h.replace("sum","_sum")+end,4,11)
  error(h.replace("sum","t".repeat(64))+end,5,75)
  for (const [op,code,at] of [
    ["rEt\n",6,0], ["a.unknown w0\n",8,7], ["unknown w0\n",9,0],
    ["mov W0 w1\n",10,3], ["add w0 w1 w?\n",11,11], ["add w0 w1 w5\n",12,10],
    ["lit w2\n",13,6], ["lit w1 1b\n",14,8], ["lit w1 01\n",15,7], ["lit w1 4294967296\n",16,7],
    ["mov w0 w1 \n",17,9], ["sub.i w0 w1 4096\n",18,12], ["lsl w0 w1 32\n",19,10],
    ["add.lsl w0 w0 w1 32\n",19,17], ["sel.eq w0 w1 w0\n",20,0],
    ["tst.1 w1\nsel.hs w0 w1 w0\n",20,9], ["add w0 w0 w1\n",21,13]
  ]) error(h+op+([6,21].includes(code) ? "" : end),code,h.length+at)
  error(h+"mov w0 w1\n".repeat(129)+end,7,h.length+1280)
  const longest = tools.diagnose(h+"lit w9 305419896\n".repeat(128)+end)
  assert(longest.words.length === 257 && longest.completed === 128)
  report.maximumSteps.diagnose = Math.max(report.maximumSteps.diagnose,longest.steps)
  report.boundaries++
  for (const [i,name] of names.entries()) {
    const prior = bindings["prior_"+name].targets[target].object
    const alternative = bindings["new_"+name].targets[target].object
    assert(data.quad.files.leaf[i] === alternative)
    const attempts = data.decisions.receipts[name]
    if (prior === alternative) { assert(!attempts); continue }
    assert(attempts.length === 5)
    for (const [j,ref] of attempts.entries()) {
      assert(ref.margin === [50000,50001,70000,100000,999999][j])
      const wire = pairedWire(data.pairs,i,ref.margin)
      const got = tools.count(wire)
      assert(got.accepted && got.margin === ref.margin && got.groupMask === ref.group_mask)
      assert(got.counts.length === 16 && got.counts.every((x,k) => x === ref.counts[k]))
      const selected = got.groupMask === 15
      assert(ref.object === (selected ? alternative : prior))
      assert(ref.action === (selected ? "SelectCandidate" : "KeepPrior"))
      if (selected) {
        report.selections.push({name,margin:ref.margin,object:ref.object})
        report.selected++
      } else report.held++
      report.nativeCounters += got.counts.length
      report.maximumSteps.trial = Math.max(report.maximumSteps.trial,got.steps)
      report.timingChecks++
    }
  }
  for (const change of [
    a => a.subarray(0,6159), a => { a[0] = 0; return a },
    a => { a.fill(0,8,16); return a }, a => { a[16] = 1; return a },
    a => { a.fill(0,24,28); return a }, a => { a.fill(0,28,32); return a }
  ]) {
    assert(!tools.count(change(pairedWire(data.pairs,0,50000))).accepted)
    report.boundaries++
  }
  assert(report.targetBindings === 160 && report.selected === 4 && report.held === 36)
  return report
}

export {replay}
