// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
function verify(policy,run,solve,pack) {
  const check = x => { if (!x) throw new Error("workload test failed") }
  const base = {weight:1,cost:1}
  const job = (gains,fields={}) => ({...base,...fields,gains})
  const flat = (d,fields) => job(Array(16).fill(d),fields)
  const tests = [
    [[],0,0,0,0],
    [[flat(-5)],1,1,0,0],
    [[flat(0,{cost:0})],1,0,0,0],
    [[flat(50),flat(50)],1,2,1,50],
    [[flat(50,{cost:2}),flat(50)],1,2,2,50],
    [[flat(2),flat(3),flat(5,{cost:2})],2,2,4,5],
    [[flat(4,{cost:2}),flat(3),flat(3)],2,2,6,6],
    [[flat(1,{weight:65535}),flat(5,{weight:0})],1,1,1,65535],
    [[flat(5,{cost:4294967295}),flat(11,{cost:0})],2,4294967295,3,16],
    [[flat(123),flat(7)],0,5,0,0],
    [[flat(5,{cost:4294967295}),flat(7,{cost:4294967295})],2,4294967295,2,7],
    [[job(Array.from({length:16},(_,i)=>i%2 ? -5 : 20)),
      job(Array.from({length:16},(_,i)=>i%2 ? 20 : -5)), flat(6)],2,2,3,15],
    [Array.from({length:8},()=>flat(4294967295,{weight:65535})),8,8,255,8*65535*4294967295],
    [Array.from({length:8},()=>flat(-4294967295,{weight:65535})),8,8,0,0]
  ]
  let maxSteps = 0
  for (const [tasks,limit,budget,mask,minimum] of tests) {
    const out = solve(run,tasks,limit,budget)
    check(out.mask === mask && out.minimum === minimum)
    maxSteps = Math.max(maxSteps,out.steps)
  }
  let state = 73555
  const next = limit => {
    state = (Math.imul(1664525,state)+1013904223)>>>0
    return state%limit
  }
  let total = 0
  for (let t = 0; t < 96; t++) {
    const count = t%6+1
    const tasks = Array.from({length:count},()=>job(Array.from({length:16},()=>next(100001)-40000),
                       {cost:next(100),weight:next(65536)}))
    const out = solve(run,tasks,next(count+1),next(301))
    total += out.enumerated
    maxSteps = Math.max(maxSteps,out.steps)
  }
  const raw = pack([flat(1)],1,1)
  const cases = [[0,0n],[8,9n],[8,2n],[16,9n],[24,4294967296n],[32,65536n],
                 [40,4294967296n],[48,0n],[168,8589934592n]]
  for (const [offset,word] of cases) {
    const changed = raw.slice()
    new DataView(changed.buffer).setBigUint64(offset,word,true)
    check(run(changed,40).rejected)
  }
  check(run(raw,39).rejected && run(raw.slice(0,-1),40).rejected && run(raw.slice(0,31),40).rejected)
  const {catalog,profile,target} = policy.describe()
  function request(weightA,weightB,limit=1,budget=1,margin=50000) {
    const requests = catalog.map(({name,source}) => ({name, source, cost:1,
      weight:name==="bitcase0_31" ? weightA : name==="bitcase1_31" ? weightB : 1}))
    return {profile,target,requests,limit,budget,margin}
  }
  const replay = []
  for (const [params,expected] of [
    [[1,1],2], [[2,1],1], [[0,0],0], [[1,1,2,2],3], [[1,1,2,1],2],
    [[1,1,0,2],0], [[1,1,2,2,50001],3], [[1,1,2,2,70000],0]
  ]) {
    const q = request(...params)
    const result = policy.advise(q)
    const {eligible,decisions,score} = result
    const selected = decisions.filter(x => x.reason === "propose").map(x => x.name)
    check(score.mask === expected && score.count === selected.length)
    check(!result.aggregateMeasured && !result.artifactExecution && !result.adopted)
    check(JSON.stringify(policy.advise({...q,requests:q.requests.slice().reverse()}))===JSON.stringify(result))
    replay.push({params,eligible,selected,score})
  }
  const edits = [
    q => {q.profile = "unregistered"}, q => {q.target = "arm64-apple-ios16.0"},
    q => {q.requests[0].source = "different"}, q => {q.requests[0].weight = -1},
    q => {q.requests[0].weight = 65536}, q => {q.requests[0].cost = 0.5},
    q => {q.requests[0].name = "unknown"}, q => {q.requests[0] = q.requests[1]},
    q => {q.margin = 1}, q => {q.limit = 9}, q => {q.budget = 4294967296}
  ]
  for (const edit of edits) {
    const q = request(1,1)
    edit(q)
    let refused = false
    try { policy.advise(q) } catch (e) { refused = e instanceof RangeError }
    check(refused)
  }
  return {cases:tests.length,randomized:96,enumeratedInRandomCases:total,maxSteps,
          packetRefusals:cases.length+3,contextRefusals:edits.length,replay}
}

export {verify}
