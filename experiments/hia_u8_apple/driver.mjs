// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Optional replay with the HIA driver alone. All call results remain inert bytes.
import {createHash} from "node:crypto"
import {readFileSync} from "node:fs"
import {resolve} from "node:path"
import {threeBufferProgram} from "../hia_arm64_portable/portable.mjs"

const [root,...extra]=process.argv.slice(2)
if(!root || extra.length)throw Error("node driver.mjs HEPTA_ROOT")
const sha=data=>createHash("sha256").update(data).digest("hex")
const read=(path,stamp)=>{
  const data=readFileSync(path,"utf8")
  if(sha(data)!==stamp)throw Error("unexpected file")
  return data
}
const source=read(resolve(root,"experiments/hia_arm64_runtime_targets/driver.hepta.inc"),
  "3c8d876ffde778b989da80f916df8550fb4e551d788b027e06388f976e8dee2c")
const load=(name,stamp)=>JSON.parse(read(new URL(name+".json",import.meta.url),stamp))
const linux=load("../hia_u8_machine/fixtures","6f10a7f2a9be62cda990ea570201937dcc0ee09292dd043e66cade3323f6530b")
const cases=[
  [3,load("macos","bf4353b48458ec8c46791e7ef61c3895efc903c83a039114e6510f8b5cc1b276")],
  [4,load("ios","fc2264c54c12eba842a215edf0e04f52ee2f09301229d6db5b19e3893f8cf8e5")]
]
const driver=threeBufferProgram(source)
const M=4*1024*1024
let compared=0
for(const [name,row] of Object.entries(linux)) {
  const input=Uint8Array.from(Buffer.from(row.object,"base64"))
  for(const [mode,table] of cases) {
    const work=new Uint8Array(M)
    work[0]=mode
    const r=driver(input,M,10000000,M,true,undefined,work)
    const expected=Buffer.from(table[name],"base64")
    if(r.n!==expected.length||!expected.every((b,i)=>r.out[i]===b))throw Error(name)
    compared++
  }
}
if(compared!==90)throw Error("fixture count")
console.log("matched",compared)
