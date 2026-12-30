// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Exact integer comparisons in the host oracle. The HIA program evaluates unsigned words.
const unit = 4294967296
const test = (truth,reason = "invalid workload") => { if (!truth) throw new RangeError(reason) }
const within = (x,end) => Number.isInteger(x) && x >= 0 && x < end

function pack(tasks,limit,budget) {
  test(Array.isArray(tasks) && tasks.length <= 8 && within(limit,9) && within(budget,unit))
  const bytes = new Uint8Array(32+144*tasks.length)
  const view = new DataView(bytes.buffer)
  bytes.set(Uint8Array.from("HIAMIX01",x => x.charCodeAt(0)))
  let pos = 8
  function put(value) {
    view.setBigUint64(pos,BigInt(value),true)
    pos += 8
  }
  put(tasks.length)
  put(limit)
  put(budget)
  for (const {weight,cost,gains} of tasks) {
    test(within(weight,65536) && within(cost,unit) && Array.isArray(gains) && gains.length === 16)
    put(weight)
    put(cost)
    for (const d of gains) {
      test(Number.isInteger(d) && Math.abs(d) < unit)
      put(unit+d)
    }
  }
  return bytes
}

// Grow feasible sets by adding one function at a time. Keep all sets, including the empty set.
function reference(tasks,limit,budget) {
  let sets = [{mask:0,count:0,expense:0,gains:Array(16).fill(0)}]
  for (const [i,t] of tasks.entries()) {
    const more = []
    for (const s of sets) {
      if (s.count >= limit || s.expense+t.cost > budget) continue
      more.push({mask:s.mask | (1<<i), count:s.count+1, expense:s.expense+t.cost,
                 gains:s.gains.map((x,k) => x+t.weight*t.gains[k])})
    }
    sets = sets.concat(more)
  }
  for (const s of sets) s.minimum = Math.min(...s.gains)
  sets.sort((a,b) => b.minimum-a.minimum || a.expense-b.expense || a.count-b.count || a.mask-b.mask)
  return {...sets[0], feasible:sets.length}
}

function solve(run,tasks,limit,budget) {
  const wire = pack(tasks,limit,budget)
  const {bytes,rejected,steps} = run(wire,40)
  test(!rejected && bytes.length === 40 && String.fromCharCode(...bytes.slice(0,8)) === "HIASEL01","HIA rejection")
  const oracle = reference(tasks,limit,budget)
  const view = new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength)
  for (const [i,key] of ["mask","minimum","expense","count"].entries()) {
    test(view.getBigUint64(8+i*8,true) === BigInt(oracle[key]), "HIA and reference disagree on "+key)
  }
  return {...oracle,steps,enumerated:1<<tasks.length}
}

function strata(rows,i) {
  const gains = []
  for (let g = 0; g < 4; g++) {
    const seed = rows.slice(96*g,96*(g+1))
    for (let link = 0; link < 4; link++) {
      const values = seed.filter(row => row[2] === link).map(row => row[5][i][3]-row[5][i][0])
      test(values.length === 24)
      gains.push(values.sort((a,b) => a-b)[11])
    }
  }
  return gains
}

// The caller supplies verified source identities and a cost model, never executable code.
// Decisions are review proposals for one archived profile. Nothing executes or is adopted.
function policy(data, tools, pairedWire, run) {
  const target = "arm64-apple-macos13"
  const profile = "Apple M5 / macOS 26.6.2 / 262144"
  test(data.quad.cpu === "Apple M5" && data.quad.os === "26.6.2" && data.quad.count === 262144)
  const names = data.quad.names
  const binding = (name,mode) => data.proofs.bindings[mode+"_"+name]
  const frames = Object.values(data.frame.bindings)
  const catalog = names.map(name => ({name,source:binding(name,"prior").source,
    prior:binding(name,"prior").targets[target].object,
    alternative:binding(name,"new").targets[target].object}))
  const margins = [50000,50001,70000,100000,999999]
  const describe = () => ({profile,target,margins:[...margins],catalog:catalog.map(x => ({...x})),
    objective:"Maximize the minimum weighted gain over 4 seeds and 4 link orders.",
    units:"Each weight is a multiplicity of recorded timing batches. Costs and budget share caller units.",
    scope:"Registered models only. The rankings are estimates. No new timings, execution or adoption."})

  function advise(query) {
    test(query.profile === profile && query.target === target, "unmeasured profile")
    const {requests,limit,budget,margin} = query
    test(Array.isArray(requests) && requests.length >= 1 && requests.length <= names.length)
    test(margins.includes(margin) && within(limit,9) && within(budget,unit))
    const indexed = new Map()
    for (const request of requests) {
      const {name,source,weight,cost} = request
      const known = catalog.find(entry => entry.name === name)
      test(known && known.source === source && !indexed.has(name), "unregistered or repeated source")
      test(within(weight,65536) && within(cost,unit))
      indexed.set(name,request)
    }
    const proposed = [], tasks = []
    const decisions = []
    for (const [i,entry] of catalog.entries()) {
      const {name,prior,alternative} = entry
      if (!indexed.has(name)) continue
      const {weight,cost} = indexed.get(name)
      const item = {name,source:entry.source,weight,cost,object:prior,schedule:data.prior[name],reason:"identical"}
      decisions.push(item)
      for (const [mode,object] of [["prior",prior],["new",alternative]]) {
        const theorem = binding(name,mode)
        const row = frames.find(r => r.export === name && r.plan === theorem.schedule)
        const abi = data.frame.targets.indexOf(target)
        const readback = tools.diagnose((mode === "new" ? data.next : data.prior)[name])
        const words = theorem.words
        test(row && row.arity === 2 && row.targets[abi][1] === object && theorem.source === entry.source)
        test(row.targets[abi][0] === theorem.targets[target].text_offset && row.words === words.length)
        test(readback.accepted && words.length === readback.words.length &&
             words.every((w,k) => Number(w) === Number(readback.words[k])), "unbound instruction words")
      }
      test(data.quad.files.leaf[i] === alternative)
      if (prior === alternative) continue
      const vote = tools.count(pairedWire(data.pairs,i,margin))
      const ref = data.decisions.receipts[name].find(r => r.margin === margin)
      test(vote.accepted && vote.margin === margin && vote.groupMask === ref.group_mask)
      test(vote.counts.length === 16 && ref.counts.length === 16 &&
           vote.counts.every((x,k) => x === ref.counts[k]), "trial mismatch")
      const admit = vote.groupMask === 15
      test(ref.object === (admit ? alternative : prior))
      item.mask = vote.groupMask
      if (!admit) { item.reason = "timing_criterion"; continue }
      item.reason = "not_in_best_set"
      proposed.push({item,alternative})
      tasks.push({weight,cost,gains:strata(data.pairs,i)})
    }
    const score = solve(run,tasks,limit,budget)
    for (const [i,{item,alternative}] of proposed.entries()) {
      if (!(score.mask & (1<<i))) continue
      item.object = alternative
      item.schedule = data.next[item.name]
      item.reason = "propose"
    }
    return {profile,target,decisions,margin,limit,budget,eligible:proposed.map(x => x.item.name),score,
            aggregateMeasured:false,artifactExecution:false,adopted:false}
  }
  return {describe,advise}
}

export {policy,solve,pack}
