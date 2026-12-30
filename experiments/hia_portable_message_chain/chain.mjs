// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Isolated data conversion only. No task, host, resource or channel exists.
import {threeBufferProgram} from "../hia_arm64_portable_inputs/core8.mjs"
import {bytes, need} from "../hia_arm64_portable_inputs/fixtures.mjs"

const runtime = "54f82e39baf0510a5d3a8ae2981a92643e21a2ab"
const targets = [
  [536, "hia/native/sdk_message.hepta",
   "d84d399a78e428a3505bd14258b0fb5a50cde46753551ff85703ac9094ba795d"],
  [537, "hia/native/sdk_message_target.hepta",
   "3246ce5e5975851c71a4f487408f8ea5a69983f711614ea7d49d58c720be4961"],
  [540, "hia/native/sdk_request_task_registry.hepta",
   "d91c46b640728c98360069329e551386c9b7d36c1da636442989edb0ae5a1bbc"],
]
const same = (a,b) => a.length === b.length && a.every((x,i) => x === b[i])
const word = (a,i) => Number(new DataView(a.buffer,a.byteOffset,a.length).getBigUint64(i,true))
const encode = value => bytes(JSON.stringify(value))
const q = (...values) => {
  const out = bytes(8*values.length)
  values.forEach((x,i) => new DataView(out.buffer).setBigUint64(8*i,BigInt(x),true))
  return out
}
const tag = key => typeof key === "string" ? 2 : 1

// Integer 7 and string "7" occupy distinct entries. A second insert supersedes
// the first, and repeated removals are observations, never new business cases.
const cases = [
  [1,7], [1,"7"], [1,-61], [1,7], [1,0], [1,-9007199254740991],
  [2,"7"], [2,"7"], [2,-61], [2,0], [2,-9007199254740991], [2,7]
]

function message(op,key,i) {
  const method = op === 1 ? "ping" : "notifications/cancelled"
  const request = op === 1
    ? {jsonrpc:"2.0",id:key,method}
    : {jsonrpc:"2.0",method,params:{requestId:key,reason:"color"}}
  const raw = encode(request)
  const wire = i % 2 ? bytes(" ",raw,"\n") : raw
  const id = op === 1 ? encode(key) : bytes(0)
  const payload = op === 2 ? encode({reason:"color",requestId:key}) : bytes(0)
  const header = bytes("HRCJR001",q(op,op === 1 ? 1 : 101,3,0,op === 1 ? tag(key) : 0,
                        op === 1 && tag(key) === 1 ? key : 0,0),192)
  header.set(q(256,method.length),64)
  if (id.length) header.set(q(256+method.length,id.length),80)
  header.set(q(256+method.length+id.length,2),96)
  if (payload.length) header.set(q(256+method.length+2,payload.length),176)
  const expected = bytes(header,method,id,"{}",payload)
  return {packet:bytes("HRCJQ001",q(1,wire.length),wire),expected,payload}
}

class Table {
  constructor() {
    this.model = bytes(4096)
    this.model.set(bytes("HRTKST02",q(15,1)))
    this.model.set(q(256),72)
    this.model.set(q(1),120)
    this.keys = new Map()
    this.pos = 256
    this.serial = 0
  }
  update(op, key, params, seq) {
    const raw = encode(key)
    const table = this.model
    let code, num = 0, flags = 0
    if (op === 1) {
      if (this.keys.has(key)) table.set(q(0),this.keys.get(key).pos+16)
      const len = Math.ceil((112+raw.length)/8)*8
      num = ++this.serial
      table.set(q(len,num,1),this.pos)
      table.set(q(tag(key),raw.length),this.pos+64)
      table.set(raw,this.pos+112)
      this.keys.set(key,{pos:this.pos,num})
      this.pos += len
      code = 1
      flags = 1
    } else {
      const offset = 64+256+"notifications/cancelled".length+2
      table.set(q(offset+params.lastIndexOf(58)+1,raw.length,tag(key)),128)
      const row = this.keys.get(key)
      if (!row) code = 3
      else {
        num = row.num
        table.set(q(0,1),row.pos+16)
        table.set(q(1),row.pos+56)
        this.keys.delete(key)
        code = 2
        flags = 34
      }
    }
    const n = this.serial, live = this.keys.size
    table.set(q(n+1),16)
    table.set(q(live,n,0,n,this.pos),40)
    table.set(q(seq),88)
    return bytes("HRTKRS02",q(code,15,num,0,0,flags,0,live,n,0,n,this.pos,0,0,0,0,seq,0,0,0,1,0,0))
  }
}

export function chain(read, sha) {
  const calls = [], engines = new Map(), table = new Table(), links = []
  for (const [id,path,pin] of targets) {
    const source = read(path)
    need(sha(source) === pin, "unexpected source "+id)
    engines.set(id,threeBufferProgram(source,id === 540 ? "packing" : "message"))
  }
  function run(index,label,role,input,size,initial) {
    const budget = 3000000
    const result = engines.get(index)(input,bytes(size),initial,budget)
    calls.push({index,label,role,budget,steps:result.steps,entries:result.entries,result:result.result,
                size:[input.length,size,initial.length],packet:sha(input),init:sha(initial),
                output:sha(result.output),state:sha(result.scratch)})
    return result
  }
  let work = bytes(4096)
  for (const [i,[op,key]] of cases.entries()) {
    const seq = i+1, label = "record-"+seq
    const {packet,expected,payload} = message(op,key,i)
    const frames = [536,537].map(index => {
      const observation = run(index,label,"parser",packet,512,bytes(65536))
      need(observation.result === expected.length &&
           same(observation.output,bytes(expected,512-expected.length)), "parsed frame "+label)
      return observation.output.subarray(0,observation.result)
    })
    need(same(frames[0],frames[1]), "parser comparison")
    const pick = i % 2, frame = frames[pick]
    // The selected parser's actual return bytes are forwarded unmodified.
    const input = bytes("HRTKRQ02",q(op,15,0,0,0,frame.length,0),frame)
    const role = seq === 4 || seq === 8 ? "repeat" : "transition"
    const seen = run(540,label,role,input,192,work)
    const reply = table.update(op,key,payload,seq)
    need(seen.result === 192 && same(seen.output,reply) && same(seen.scratch,table.model),
         "table observation "+label)
    work = seen.scratch
    links.push({label,source:536+pick,bytes:frame.length,frame:sha(frame),
                code:word(reply,8),token:word(reply,24),keys:table.keys.size})
    if (seq === 3) {
      const short = run(540,"truncated","reject",input.slice(0,-1),192,work)
      need(short.result === 0xffffffff && same(short.scratch,work) && !short.output.some(Boolean),
           "truncated input changes live table")
    }
  }
  need(table.keys.size === 0, "pending keys")
  const valid = message(1,7,0).packet
  for (const index of [536,537]) {
    const invalid = bytes("HRCJQ001",q(1,1),"{")
    const malformed = run(index,"syntax","diagnostic",invalid,512,bytes(65536))
    need(malformed.result === 256 && same(malformed.output,bytes("HRCJR001",504)), "JSON diagnostic")
    for (const [label,packet,size,width,code] of [
      ["length",valid.slice(0,-1),512,65536,0xffffffff],
      ["output",valid,255,65536,0xfffffffe],
      ["work",valid,512,65535,0xfffffffe]
    ]) {
      const ret = run(index,label,"reject",packet,size,bytes(width))
      need(ret.result === code && !ret.output.some(Boolean) && !ret.scratch.some(Boolean), label)
    }
  }
  for (const parser of [536,537]) {
    const rows = calls.filter(c => c.index === parser && c.role === "parser")
    for (const [x,y] of [[0,3],[6,7]]) {
      need(rows[x].packet !== rows[y].packet && rows[x].output === rows[y].output,
           "whitespace changes projection")
    }
  }
  return {schema:"hia.portable.message-chain.v1",runtime,native:false,startedTasks:0,sources:targets,
          calls,links,steps:calls.reduce((n,c) => n+c.steps,0),
          entries:calls.reduce((n,c) => n+c.entries,0)}
}
