// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Independent reconstruction of the x86-64 test caller's byte transport.
// Native receipts are read as JSON only. No executable object is loaded.
import {bytes,need} from "../hia_arm64_portable_inputs/fixtures.mjs"
import {meter,compareNative} from "./meter.mjs"

const guard = bytes("HIA-array-guard!")
export function frame(input,output,work,status=0) {
  const sizes = [input.length,output.length,work.length]
  need(sizes.every((n,i) => n > 0 && n <= [2**21,2**21,4096][i]), "frame size")
  need(Number.isInteger(status) && status >= 0 && status <= 0xffffffff, "frame status")
  const header = bytes(32), view = new DataView(header.buffer)
  view.setUint32(0,status,true)
  view.setUint32(4,0x5aa5544a,true)
  sizes.forEach((n,i) => view.setBigUint64(8+8*i,BigInt(n),true))
  return bytes(header,guard,input,guard,output,guard,work,guard)
}

export function wire(read,sha,raw) {
  const ticks = read("experiments/hia_portable_message_chain/ticks.json")
  need(sha(ticks) === "9c327e83923c091db3f6bcd85e036497d7fe5d486c6f7af8cc4cb790ddb62c66","ticks")
  compareNative(raw,JSON.parse(ticks),sha)
  const rows = raw.trimEnd().split("\n").map(line => JSON.parse(line))
  const pending = new Map()
  for (const row of rows)
    for (const c of row.checks) pending.set(row.index+"/"+c.case,c)
  let count=0, sent=0, received=0
  const observe = (p,input,initial,work,r) => {
    const id = p.index+"/"+p.label, c = pending.get(id)
    need(c && c.role === p.role && c.denied === (p.role === "reject"), "case "+id)
    for (const field of ["packet","start","init","result","output","state","budget"])
      need(c[field] === p[field], "comparison "+id+" "+field)
    const before = frame(input,initial,work)
    need(c.bytes_sent === before.length && c.initial === sha(before), "sent "+id)
    const after = frame(input,r.output,r.scratch,r.result)
    need(c.bytes_compared === after.length && c.readback === sha(after), "received "+id)
    pending.delete(id)
    count++
    sent += before.length
    received += after.length
  }
  const measured = meter(read,sha,observe)
  need(!pending.size && count === measured.length, "all frames")
  need(JSON.stringify(measured,null,2)+"\n" === ticks, "all steps")
  return {programs:rows.length,calls:count,frames:2*count,sent,received,
          steps:measured.reduce((n,r) => n+r.vm,0)}
}
