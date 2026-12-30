// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Prefixes are inert data. Do not save them or execute their contents.
import {threeBufferProgram} from "../hia_arm64_portable_inputs/core8.mjs"
import {bytes,need} from "../hia_arm64_portable_inputs/fixtures.mjs"

export const prefixes = [
  [
    328,
    "hia/native/directory_service_prefix.hepta",
    "b3fe31df8022f1b3e890b4dd486b370080f827449e8e9f4d4637c0cccad276c8",
    16092,
    32
  ],
  [
    623,
    "hia/native/workdir_service_prefix.hepta",
    "3fbe21989c90c3062728e63f0b99902d9b5d662f344636ce6fea2b71d742e352",
    12805,
    26
  ]
]

// Independently decode the offset, literal and width of each straight-line
// write. Require contiguous coverage with no gaps, overlaps or omitted tail.
function literals(source,size,chunks) {
  const functions=source.split("\nfn ")
  const first=functions[1].split("block b2(")[0]
  need(first.includes('v3:usize = buffer.len(v0)') && first.includes('v4:u64 = int.cast(v3)') &&
       first.includes('v5:u64 = const() {"value":0}') && first.includes("v6:bool = compare.ne(v4,v5)") &&
       first.includes("branch v6 b1(") && first.includes('v13:u64 = const() {"value":4294967295}') &&
       first.includes("v14:u32 = int.cast(v13)") && first.includes("ret(v14)"),"empty input guard")
  const body=bytes(size)
  let next=0, writes=0
  for (let k=1;k<=chunks;k++) {
    const data=functions[k+1].split("\n")
    need(data[0].startsWith("f"+k+"(") && data[1]==="block b0(v0:mutbuf)", "writer")
    const values=new Map()
    for (const line of data.slice(2)) {
      if (line==="end" || line.startsWith("  ret(")) continue
      const literal=line.match(/^  (v\d+):u64 = const\(\) \{"value":(\d+)\}$/)
      if (literal) {
        values.set(literal[1],BigInt(literal[2]))
        continue
      }
      const m=line.match(/^  v\d+:u64 = call\(v0,(v\d+),(v\d+),(v\d+)\) \{"function":"f(\d+)"\}$/)
      need(m && +m[4]===chunks+3, "literal emitter")
      const [pos,value,width]=m.slice(1,4).map(register=>values.get(register))
      need(pos===BigInt(next) && width>0n && width<=8n && pos+width<=BigInt(size),"coverage")
      for (let p=0n;p<width;p++) body[next++]=Number((value>>(8n*p)) & 255n)
      writes++
    }
  }
  need(next===size,"final extent")
  return {body,writes}
}

export function verifyPrefixes(read,sha) {
  return prefixes.map(([index,path,pin,size,chunks])=>{
    const source=read(path)
    need(sha(source)===pin,"prefix source")
    const run=threeBufferProgram(source)
    const {body,writes}=literals(source,size,chunks)
    const cases=[]
    const same=(a,b)=>a.length===b.length && a.every((x,i)=>b[i]===x)
    for (const [label,input,cap,expected] of [
      ["exact",bytes(0),size,size],
      ["spare",bytes(0),size+17,size],
      ["short",bytes(0),size-1,0xfffffffe],
      ["byte",bytes("X"),size,0xffffffff],
      ["braces",bytes("{}"),size+17,0xffffffff],
      ["both",bytes("X"),1,0xffffffff]
    ]) {
      const work=bytes(4096).fill(0x3c)
      const r=run(input,bytes(cap).fill(90),work,3000000)
      const reference=bytes(cap).fill(90)
      if (expected===size) reference.set(body)
      need(r.result===expected && same(r.output,reference) && same(r.scratch,work),label)
      cases.push({label,size:input.length,capacity:cap,result:r.result,
                  steps:r.steps,entries:r.entries,output:sha(r.output)})
    }
    return {index,path,pin,size,writes,digest:sha(body),cases}
  })
}
