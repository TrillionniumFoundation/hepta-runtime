// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {ascii} from "../hia_portable_platform/build.mjs"
import {need,equal} from "../hia_portable_platform/elf.mjs"
import {names} from "../hia_portable_platform/source.mjs"
import {numbered} from "./promote.mjs"
import {largeBuffers} from "./wide.mjs"

const M = 1048576
const targets = ["aarch64-unknown-linux-gnu","aarch64-linux-android",
                 "arm64-apple-macos13","arm64-apple-ios16.0","aarch64-pc-windows-msvc"]
const dispatch = {
  1:[29,30,31,33,34,36,38,39,40,42,46,47,48,49,50,51,52,53,54,55,56,57,58,59,72,122,123,124,125,126,127,128,129,130,131,132,133,134,137,138,139,140,141,142,143,144,145,146,147,148,150],
  2:[37,41,43],
  3:[35,45],
  4:[0,1,2,3,4,5,6,7,8,9,10,22,26,27,28,32,44,60,61,64,65,67,68,69,70,71,74,75,76,77,78,79,80,81,82,83,84,85,86,87,88,89,90,91,92,93,94,95,96,97,98,99,119,121,135,136,149],
  5:[120,223]
}
const selected = Object.values(dispatch).flat().sort((a,b)=>a-b)
const proofHash = "4099df0a8fdb0d4e1580ee5f868061f5a564e692b6542711c20bd0f30a499a17"

function bytes(r,limit) {
  need(r.n>0 && r.n<=r.out.length && r.n<=limit,"refusal or size "+r.n)
  return r.out.slice(0,r.n)
}

function prepare(ctx,data,proof,interpret) {
  need(ctx.digest(proof)===proofHash,"canonical Core records")
  const rows = data.ledger.trimEnd().split("\n").map(JSON.parse)
  const cores = JSON.parse(proof).cases
  const version = numbered(ctx.inputs[4])
  const rename = ctx.digest(ascii(version))
  need(rename==="277073806969348bd56d1bf1def897f8ba56bfbfdc44c337a245733085b7a598","version")
  const tools = {
    route:ctx.route, nominal:interpret(ctx.inputs[1]), task:interpret(ctx.inputs[2]),
    admission:interpret(ctx.inputs[3]), longAdmission:largeBuffers(ctx.inputs[3]), version:interpret(version), emit:largeBuffers(ctx.inputs[5]),
    frontend:interpret(ctx.inputs[6]), assembler:ctx.compiler, writer:ctx.writer,
    driver:ctx.driver, windows:interpret(ctx.inputs[10])
  }
  need(rows.length===570 && cores.length===5 && names.every(k=>typeof tools[k]==="function"),"inputs")
  return {rows,cores,rename,tools,digest:ctx.digest}
}

// HIA performs each transformation. The host coordinates the calls and checks
// the returned protocol. It does not render Core or emit target instructions.
function compile(set,i,source) {
  const {tools,digest,rows,cores} = set
  const row = rows[i]
  need(selected.includes(i) && source.length<=262144 && digest(source)===row.source,"fixed source "+i)
  const stat = {}
  function run(role,input,out,work,key=role,snapshot) {
    need(stat[key]===undefined,"duplicate "+key)
    const long = input.length>131072 && (role==="admission" || role==="emit")
    const fn = long && role==="admission" ? tools.longAdmission : tools[role]
    const r = fn(input,out*M,long ? 400000000 : 100000000,work,true,undefined,snapshot)
    stat[key] = r.steps
    return r
  }
  // Slice all five requests according to the HIA driver. Run the common
  // Linux stage once only after verifying the five payloads are identical.
  const requests = targets.map((target,j)=>{
    const header = ascii(target+"\n")
    const raw = new Uint8Array(header.length+source.length)
    raw.set(header)
    raw.set(source,header.length)
    const choice = run("driver",raw,4,4*M,"header"+j).n
    const selector = choice>>>8, body = raw.subarray(choice&255)
    need(selector===j+1 && equal(body,source),"target selection")
    return {selector,body}
  })
  const input = requests[0].body
  const route = run("route",input,4,4*M).n
  need(dispatch[route]?.includes(i),"route "+i+" "+route)
  let linux, core, lowered
  if (route===5) {
    const image = bytes(run("assembler",input,1,M),M)
    linux = bytes(run("writer",input,4,image.length,"writer",image),M)
  } else {
    if (route===4) {
      core = bytes(run("frontend",input,1,4*M),M)
    } else {
      let raw = input
      if (route!==1) {
        raw = bytes(run(route===2?"nominal":"task",input,1,4*M),M/4)
        const expected = cores.find(c=>c.source===row.path)
        need(expected?.canonical_match && expected.primitive_verified &&
             expected.input_sha256===row.source && expected.core_bytes===raw.length &&
             expected.core_sha256===digest(raw),"canonical Core "+i)
        lowered = {bytes:raw.length,sha256:digest(raw)}
      }
      need(run("admission",raw,4,4*M).n===0,"admit "+i)
      core = bytes(run("version",raw,1,4*M),M)
      let before = ""
      for (let pos=0;pos<raw.length;pos+=16384)
        before += String.fromCharCode(...raw.subarray(pos,pos+16384))
      const mark = /"hepta\.hia\.program\.v[1-9]"/g
      need(before.match(mark)?.length===1 &&
           equal(core,ascii(before.replace(mark,x=>x.endsWith('9"')?x:'"hepta.hia.program.v8"'))),
           "promotion "+i)
      // Additional audit only. The original ARM64 bridge calls admission once.
      need(run("admission",core,4,4*M,"readmit").n===0,"promoted admission "+i)
    }
    linux = bytes(run("emit",core,32,16*M),M)
  }
  need(linux.length===row.sizes[0] && linux.length%8===0 &&
       digest(linux)===row.objects[0],"Linux reference "+i)
  const outputs = requests.map(({selector},j)=>{
    if (selector===1) return linux
    const work = new Uint8Array(4*M)
    work[0] = selector
    const role = selector===5?"windows":"driver"
    const object = bytes(run(role,linux,4,work.length,"target"+j,work),M)
    need(object.length===row.sizes[j] && digest(object)===row.objects[j],"target "+i+"/"+j)
    return object
  })
  const record = {id:i,path:row.path,source:row.source,route}
  if (lowered) record.canonical = lowered
  if (core) record.emit_input = {bytes:core.length,sha256:digest(core)}
  record.steps = stat
  record.outputs = digest(ascii(outputs.map(o=>digest(o)).join("")))
  return {record,outputs}
}

export {prepare,compile,targets,selected,dispatch}
