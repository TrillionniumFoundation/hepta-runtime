// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync,writeFileSync} from "node:fs"
import {createHash} from "node:crypto"
import {resolve} from "node:path"
import {source} from "../hia_simd_unroll/author.mjs"
import {threeBufferProgram} from "../hia_arm64_portable/portable.mjs"
import {referenceObject} from "../hia_portable_objects/reference.mjs"

const [H,W,...extra]=process.argv.slice(2)
if (!H || !W || extra.length) throw Error("node produce.mjs HEPTA STAGED_DIR")
const sha=b=>createHash("sha256").update(b).digest("hex")
const require=(x,msg)=>{if(!x) throw Error(msg)}
const get=file=>readFileSync(new URL(file,import.meta.url),"utf8")
const base=file=>get("../hia_arm64_neon/"+file)
const vector=base("vector.hepta.inc"),plans=base("plans.json")
require(sha(vector)==="34a9b711cd9ec175216fb354a3f48a11643878d2ecac39c4d3536d9f19d25f2a" && sha(plans)==="d01d4404b2832e44f3626133d3cead35016e455476f86cc30a3c3ac44fcdb340","baseline")
const z=JSON.parse(plans).z.replace("hia_batch_z","m2_batch_z")
const original=source(vector,{z})
require(sha(original)==="520590d117800b876f07ab067c22a5e6cabda2b53175528283219fe18523e443","unroller identity")
const src=original.replace('  v56:u64 = call(v28)', '  v60:u64 = call(v29,v30,v43,v55) {"function":"f16"}\n  v56:u64 = call(v28)')
    .replace('call(v28,v29,v32,v58,v55)','call(v28,v29,v32,v58,v60)')+get("compact.hepta.inc")
require(sha(src)==="8f8fa48c002a510d63b7e9eed4e619fe773e2bf7da65bd3f6c9bf511b5c9960a","compact identity")
const shift=readFileSync(resolve(H,"experiments/hia_arm64_leaf_shift/shift.hepta.inc"),"utf8")
require(sha(shift)==="d3305ce40826059be99dd0d04f71fa4b39ac72f78483126294c641bee5ca4b49","writer")
const writer=shift.split("fn f6(")[1].split("fn f7(")[0]
const body=get("../hia_simd_macos/bridge.hepta.inc")+src.slice(src.indexOf("\n")+1)
  .replace(/^fn f0\(/,"fn f14(")+"fn f15("+writer
const [head,...fs]=body.trimEnd().split("\nfn f")
const apple=[head,...fs.sort((a,b)=>parseInt(a,10)-parseInt(b,10))].join("\nfn f")+"\n"
require(sha(apple)==="d3a3cc574716220e0fc2a9b9b934499a75fa06ff2542bb3d600e65cd838901c4","Apple stage")
const produce=threeBufferProgram(src),mac=threeBufferProgram(apple)
const bins={}
for(const count of [2,4]) {
  const name="m"+count+"_batch_z"
  const plan=z.replace("m2_batch_z",name)
  const run=(tool,text)=>tool(Uint8Array.from(text,c=>c.charCodeAt(0)),4096,1000000,4096,true)
  const elf=run(produce,plan),obj=run(mac,plan)
  const words=Array.from({length:23+count*5/2},(_,i)=>new DataView(elf.out.buffer).getUint32(64+i*4,true))
  for(const [which,v] of [[0,elf],[2,obj]]) {
    const ref=referenceObject(which,name,words)
    require(v.n===ref.length&&ref.every((b,i)=>b===v.out[i]),"object layout")
  }
  for(const bad of [plan.replace("m"+count,"u"+count),plan.replace(".16",".31"),plan.slice(0,-1),plan+"\n",plan.replace("v2","v3")])
    require(run(produce,bad).n===0xffffffff&&run(mac,bad).n===0xffffffff,"refusal")
  const bytes=obj.out.slice(0,obj.n)
  bins[name]={words,plan,sha256:sha(bytes),linux:sha(elf.out.slice(0,elf.n)),
    hex:Array.from(bytes,b=>b.toString(16).padStart(2,"0")).join("")}
}
writeFileSync(resolve(W,"compact.json"),JSON.stringify(bins,null,2)+"\n",{flag:"wx",mode:0o600})
writeFileSync(resolve(W,"compact.hepta"),src,{flag:"wx",mode:0o600})
console.log(sha(src))
