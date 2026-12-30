// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {ascii} from "./build.mjs"
import {equal,need} from "./elf.mjs"
import {source} from "./source.mjs"
import {coefficients,fixed,labels,sample,mov} from "./probes.mjs"

const image = "7dc84ddb59c9c7461956937b71e79f6bffb9fe70d35cadc9da452d49a1af2584"
const streamHash = "f42080e110e266a785a01cf43ba9a076c94e71246f740eeec7e6bfd297c7b80c"
const imageBytes = 3145728
const generations = 5

function fixtures(data,reference,load,digest) {
  const stream = ascii(source(data).join(""))
  need(stream.length===2531633 && digest(stream)===streamHash,"module stream")
  const rows = data.ledger.trimEnd().split("\n").map(JSON.parse)
  need(rows.length===570 && reference.length===coefficients.length,"input sets")
  const recorded = fixed.map(i=>{
    const r = rows[i]
    const raw = load(r.path)
    need(digest(raw)===r.source && raw.length>0 && raw.length<=65536,"source "+i)
    const objects = labels.map((_,j)=>({bytes:r.sizes[j],sha256:r.objects[j]}))
    return {name:"h"+i,raw,objects}
  })
  const fresh = coefficients.map((k,i)=>{
    const raw = ascii(sample(k)), r = reference[i]
    need(k===r.k && digest(raw)===r.source && !data.ledger.includes(r.source),"new input")
    return {name:"k"+k,k,raw,objects:r.objects}
  })
  const all = [...recorded,...fresh]
  need(new Set(all.map(item=>digest(item.raw))).size===23,"distinct inputs")
  const objects = new Set(all.flatMap(item=>item.objects.map(o=>o.sha256)))
  need(objects.size===103,"distinct objects")
  const schedule = Array.from({length:generations},(_,i)=>[
    ...recorded, fresh[0], fresh[1], fresh[2+i]
  ])
  const history = JSON.parse(data.receipt)
  const bad = stream.subarray(0,stream.length-1)
  need(history.rejected.no_lf===digest(bad),"truncated stream")
  const first = source(data)[0]
  const broken = ascii(first.replace("buffer.len(","buffer.na("))
  const wrong = new Uint8Array(stream.length-1)
  wrong.set(broken)
  wrong.set(stream.subarray(first.length),broken.length)
  need(history.rejected.unknown_op===digest(wrong),"unsupported operation")
  return {stream,bad,wrong,schedule,objects:objects.size}
}

function request(target,input) {
  const header = ascii(target+"\n")
  const bytes = new Uint8Array(header.length+input.length)
  bytes.set(header)
  bytes.set(input,header.length)
  return bytes
}

function compare(known,entry,j,bytes,digest) {
  const ref = entry.objects[j]
  need(bytes.length===ref.bytes && digest(bytes)===ref.sha256,entry.name+" "+labels[j])
  if (entry.k!==undefined) need(mov(bytes,entry.k)===ref.mov,"coefficient")
  const key = entry.name+"/"+j
  if (!known.has(key)) {
    known.set(key,bytes.slice())
    return 0
  }
  need(equal(known.get(key),bytes),"cross-generation "+key)
  return 1
}

export {fixtures,request,compare,image,imageBytes,generations,streamHash}
