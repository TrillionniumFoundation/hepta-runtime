// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync,writeFileSync} from "node:fs"
import {createHash} from "node:crypto"
import {resolve} from "node:path"
import {threeBufferProgram} from "../hia_arm64_portable/portable.mjs"
import {referenceObject} from "../hia_portable_objects/reference.mjs"

const [H,W,...extra]=process.argv.slice(2)
if (!H || !W || extra.length) throw Error("node order.mjs HEPTA PAIR_STAGE_DIRECTORY")
const read=f=>readFileSync(resolve(W,f),"utf8")
const local=f=>readFileSync(new URL(f,import.meta.url),"utf8")
const sha=b=>createHash("sha256").update(b).digest("hex")
const check=(ok,msg)=>{if(!ok)throw Error(msg)}
const previous=read("paired.hepta"),data=read("paired.json")
check(sha(previous)==="7d189997b155350696efa3b09d7765265232f4aebc4e8f3ce974017120a5b8a1" &&
      sha(data)==="94cb6043cebca52c4beb3057a33cf8428f0d7fd0920300d54948a52ea84593f8","paired baseline")
function once(value,a,b) {
  check(value.split(a).length===2,"HIA dependency drift")
  return value.replace(a,b)
}
const tags="vwxy"
let src=previous
for(let i=0;i<4;i++) {
  const word=tag=>String(7017275624832119328n+BigInt(tag.charCodeAt(0)-109)*16777216n)
  src=once(src,word("mpqr"[i]),word(tags[i]))
}
src=once(src,'v8:bool = compare.eq(v6,v7)\n  v9:u64 = const() {"value":114}',
  'v8:bool = compare.ge(v6,v7)\n  v9:u64 = const() {"value":114}')
src=once(src,'  v56:u64 = call(v28)', '  v62:u64 = call(v28,v29,v61) {"function":"f18"}\n  v56:u64 = call(v28)')
src=once(src,'call(v28,v29,v32,v58,v61)','call(v28,v29,v32,v58,v62)')+local("order.hepta.inc")
const shift=readFileSync(resolve(H,"experiments/hia_arm64_leaf_shift/shift.hepta.inc"),"utf8")
check(sha(shift)==="d3305ce40826059be99dd0d04f71fa4b39ac72f78483126294c641bee5ca4b49","writer")
const writer=shift.split("fn f6(")[1].split("fn f7(")[0]
const mac=local("../hia_simd_macos/bridge.hepta.inc")+src.slice(src.indexOf("\n")+1)
  .replace(/^fn f0\(/,"fn f14(")+"fn f15("+writer
const [head,...fs]=mac.trimEnd().split("\nfn f")
const apple=[head,...fs.sort((x,y)=>parseInt(x,10)-parseInt(y,10))].join("\nfn f")+"\n"
check(sha(src)==="3b1264037d0060624f524d382e62edce1cecb8547c1a435500a0689c03ef5d7d"&&sha(apple)==="e7767e6faddc7ae88e930cede01006e7406e3684f36344a71366dc117ea2eafe","HIA sources")
const programs=[src,apple].map(x=>threeBufferProgram(x))
const call=(fn,plan)=>fn(Uint8Array.from(plan,c=>c.charCodeAt(0)),4096,1000000,4096,true)
const payload={},original=JSON.parse(data).r4_batch_z
for(const tag of tags) {
  const name=tag+"4_batch_z",plan=original.plan.replace("r4_batch_z",name)
  const [elf,obj]=programs.map(f=>call(f,plan))
  const words=Array.from({length:39},(_,i)=>new DataView(elf.out.buffer).getUint32(64+i*4,true))
  for(const [id,response] of [[0,elf],[2,obj]]) {
    const ref=referenceObject(id,name,words)
    check(response.n===ref.length&&ref.every((b,i)=>b===response.out[i]),"object")
  }
  for(const bad of [plan.replace("4_","2_"),plan.replace(name,"n4_batch_z"),plan.replace(".16",".15"),plan.slice(1),plan+"\n"])
    for(const f of programs) check(call(f,bad).n===4294967295,"plan admission")
  const bytes=obj.out.slice(0,obj.n)
  payload[name]={words,plan,sha256:sha(bytes),linux:sha(elf.out.slice(0,elf.n)),
    hex:Array.from(bytes,b=>b.toString(16).padStart(2,"0")).join("")}
}
writeFileSync(resolve(W,"order.json"),JSON.stringify(payload,null,2)+"\n",{flag:"wx",mode:0o600})
writeFileSync(resolve(W,"order.hepta"),src,{flag:"wx",mode:0o600})
console.log(sha(src))
