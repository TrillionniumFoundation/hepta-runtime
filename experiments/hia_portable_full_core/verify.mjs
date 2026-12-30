// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {ascii,decode} from "../hia_portable_bootstrap/render.mjs"
import {counts,plan,wire,quote} from "../hia_portable_bootstrap/core.mjs"
import {restore} from "../hia_portable_bootstrap/source.mjs"
import {targetsFor} from "../hia_portable_bootstrap/targets.mjs"
import {renderer,hardLimit} from "./renderer.mjs"

const M = 1048576
const same = (a,b) => a.length===b.length && a.every((v,i)=>v===b[i])
function need(ok,why) {
  if (!ok) throw Error(why)
}

function seed(size,nodes) {
  const bytes = new Uint8Array(size)
  const v = new DataView(bytes.buffer)
  v.setBigUint64(48,BigInt(nodes),true)
  v.setBigUint64(56,128n,true)
  return bytes
}

function controls(tool,raw,digest) {
  // Same source, complete input, initial state, budget and return ABI.
  const graph = JSON.parse(quote(decode(raw)))
  const one = i=>wire({...graph,functions:[graph.functions[i]]})
  const cases = [
    ["entry",one(0),true],
    ["last",one(37),true],
    ["truncated",one(0).slice(0,-1),false],
    ["unexpected","[]",false],
    ["duplicate",'{"module":"x","module":"y"}',false]
  ]
  const records = []
  for (const [name,text,valid] of cases) {
    const limit = 50000000, cap = 2*M, state = seed(cap,16384)
    const input = ascii(text), initial = state.slice()
    const fast = tool.run(input,cap,state,limit)
    need(same(state,initial) && same(input,ascii(text)),name+" mutation")
    const old = tool.reference(input,cap,limit,cap,true,undefined,state)
    need(same(state,initial) && same(input,ascii(text)),name+" reference mutation")
    need(fast.steps===old.steps && fast.n===old.n && same(fast.work,old.work) &&
         same(fast.out,old.out),name+" state")
    need(valid ? fast.n>0 && fast.n<M : fast.n>=0xfffffff0,name+" status")
    records.push({name,n:fast.n,steps:fast.steps,output:digest(fast.out),work:digest(fast.work)})
  }
  const limited = (budget,reason) => {
    try { tool.run(raw,8*M,seed(8*M,131072),budget) } catch (e) {
      return e instanceof TypeError && e.message===reason
    }
    return false
  }
  need(limited(100000000,"step limit") && limited(hardLimit+1,"budget"),"budget guard")
  return records
}

function finish(data,steps,raw,r,records,outputs,digest) {
  need(r.n===data.frontend.length && r.steps<=hardLimit,"whole result")
  need(decode(r.out.subarray(0,r.n))===data.frontend,"complete source")
  return {source:digest(ascii(data.frontend)),...counts(plan(data.frontend)),
          core_bytes:raw.length,core:digest(raw),frontend_steps:steps,
          renderer:{calls:1,output_bytes:r.n,steps:r.steps,limit:hardLimit,arena_bytes:8*M,
                    max_nodes:131072,max_depth:128},
          complete_buffer_comparisons:records,rejected_budgets:[100000000,hardLimit+1],
          targets:outputs,generated_code_executed:false}
}

function test(data,pins,compile,digest) {
  const restored = restore(data)
  for (const key of ["assembler","writer"])
    need(digest(ascii(restored[key]))===pins.restored[key],"restored "+key)
  const sources = {...data,...restored}
  const tools = Object.fromEntries(["frontend","assembler","driver","writer","windows"]
    .map(key=>[key,compile(sources[key])]))
  const result = tools.frontend(ascii(data.frontend),2*M,100000000,131072,true)
  const raw = result.out.slice(0,result.n)
  need(result.n===raw.length && same(raw,ascii(wire(plan(data.frontend)))),"independent Core")
  const engine = renderer(data.render,compile,plan)
  const records = controls(engine,raw,digest)
  const output = engine.run(raw,8*M,seed(8*M,131072),hardLimit)
  const text = decode(output.out.subarray(0,output.n))
  need(text===data.frontend,"source")
  const record = JSON.parse(data.ledger.split("\n")[201])
  const targets = targetsFor(text,record,tools,ascii,digest)
  return finish(data,result.steps,raw,output,records,targets,digest)
}

export {test}
