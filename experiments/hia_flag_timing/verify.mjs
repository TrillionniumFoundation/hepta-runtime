// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync} from "node:fs"

function verify(disassembly,bindings,table) {
  const functions = new Map()
  let current = null
  for (const s of disassembly.split("\n")) {
    const name = /^\s*[\da-f]+ <([^>]+)>:$/.exec(s)
    if (name) {
      current = []
      functions.set(name[1],current)
    }
    const line = /^\s*[\da-f]+:\s+([\da-f]{8})\s+(\S+)\s*(.*)$/.exec(s)
    if (current && line) current.push({word:parseInt(line[1],16),op:line[2],args:line[3]})
  }
  const need = (ok,reason)=>{ if (!ok) throw Error(reason) }
  const matches = (ins,start,pattern)=>pattern.every((w,j)=>ins[start+j]?.word===w)
  for (const c of bindings.verified) {
    need(matches(functions.get(c.name)||[],0,c.words.map(Number)),"linked HIA body "+c.name)
  }
  for (const arity of [2,3,6]) need(functions.get("empty"+arity)?.[0]?.word===0xd65f03c0,"RET")
  const report = {}
  for (const [name,{call,bodies}] of Object.entries(table)) {
    const f = functions.get(name)
    need(f?.length,"missing "+name)
    const calls = f.filter(line=>/^bl(r|raa|rab)?$/.test(line.op))
    if (call) {
      need(calls.length>0 && calls.every(line=>line.op==="bl" && line.args.endsWith("<"+call+">")),
           "expected direct BL "+name+" "+JSON.stringify(calls))
    } else need(!calls.length,"call in inline path "+name)
    const positions = []
    let start = 0
    for (const body of bodies) {
      const pos = f.findIndex((_,idx)=>idx>=start && matches(f,idx,body))
      need(pos>=0,"inlined words "+name)
      positions.push(pos)
      start = pos+body.length
    }
    report[name]={expected_call:call,call_sites:calls.length,inline_word_offsets:positions}
  }
  need(Object.keys(report).length===95,"wrapper count")
  return report
}

const file = p=>readFileSync(p,"utf8")
const checked = verify(file("disassembly.txt"),JSON.parse(file("verified.json")),JSON.parse(file("check.json")))
process.stdout.write(JSON.stringify(checked,null,2)+"\n")
