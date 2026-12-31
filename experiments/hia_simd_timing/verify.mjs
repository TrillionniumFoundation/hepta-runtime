// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync} from "node:fs"

function verify(disassembly,bindings) {
  const functions=new Map()
  const need=(v,m)=>{if(!v) throw Error(m)}
  let current
  for (const s of disassembly.split("\n")) {
    const name=/^\s*[\da-f]+ <([^>]+)>:$/.exec(s)
    if (name) {
      current=[]
      functions.set(name[1],current)
    }
    const line=/^\s*[\da-f]+:\s+([\da-f]{8})\s+(\S+)\s*(.*)$/.exec(s)
    if (line && current) current.push({word:Number("0x"+line[1]),op:line[2],args:line[3]})
  }
  const report={}
  for (const test of bindings.verified) for (const method of ["hia","cpp","rust"]) {
    const symbol=method+"_batch_"+test.key
    const raw=functions.get(symbol)
    need(raw?.length,"missing "+symbol)
    if (method==="hia") need(test.words.every((w,i)=>Number(w)===raw[i]?.word),"linked body "+symbol)
    const list=method==="hia"?raw.slice(0,test.words.length):raw
    const calls=list.filter(l=>/^bl(r|raa|rab)?$/.test(l.op))
    need(!calls.length,"unexpected call "+symbol)
    const lanes=list.filter(l=>/\b(v\d+\.(2s|4s|8h|8b|16b|2d)|z\d+\.[bhsd])\b/.test(l.args))
    const ops=[...new Set(lanes.map(l=>l.op))]
    need(lanes.length>0,"no vector operations "+symbol)
    report[symbol]={words:list.length,calls:calls.length,vector_operands:lanes.length,ops}
  }
  need(Object.keys(report).length===15,"linked routines")
  return report
}
const file=p=>readFileSync(p,"utf8")
process.stdout.write(JSON.stringify(verify(file("disassembly.txt"),JSON.parse(file("verified.json"))),null,2)+"\n")
