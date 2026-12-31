// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync,writeFileSync} from "node:fs"
import {createHash} from "node:crypto"
import {resolve} from "node:path"
import {threeBufferProgram} from "../hia_arm64_portable/portable.mjs"
import {referenceObject} from "../hia_portable_objects/reference.mjs"

const [H,W,...extra]=process.argv.slice(2)
if (!H || !W || extra.length) throw Error("node plan.mjs HEPTA MLA_STAGE_DIRECTORY")
const read=f=>readFileSync(resolve(W,f),"utf8")
const local=f=>readFileSync(new URL(f,import.meta.url),"utf8")
const sha=b=>createHash("sha256").update(b).digest("hex")
const check=(ok,msg)=>{if(!ok)throw Error(msg)}
const prev=read("compact.hepta"),base=read("compact.json")
check(sha(prev)==="8f8fa48c002a510d63b7e9eed4e619fe773e2bf7da65bd3f6c9bf511b5c9960a" &&
      sha(base)==="41e77765ecce2e5b207c6bcca484e9b2676a7b5e62be8c6cb659ac894a52d762","MLA baseline")
// Constrain byte 12 to the digit '4'. The remaining 7 bytes of the
// second little-endian word may differ from the baseline at byte 11 only.
const a=prev.indexOf("fn f11("),b=prev.indexOf("fn f12(")
const test=prev.slice(a,b).replace('v14:u64 = const() {"value":50}', 'v14:u64 = const() {"value":52}')
  .replace('v31:bool = compare.eq(v29,v30)', 'v79:bool = compare.eq(v29,v30)\n'+
    '  v80:u64 = const() {"value":7017275624882450976}\n  v81:bool = compare.eq(v29,v80)\n'+
    '  v82:u64 = const() {"value":7017275624899228192}\n  v83:bool = compare.eq(v29,v82)\n'+
    '  v84:u64 = const() {"value":7017275624916005408}\n  v85:bool = compare.eq(v29,v84)\n'+
    '  v86:bool = bool.or(v79,v81)\n  v87:bool = bool.or(v83,v85)\n  v31:bool = bool.or(v86,v87)')
const src=prev.slice(0,a).replace('  v56:u64 = call(v28)',
  '  v61:u64 = call(v28,v29,v60) {"function":"f17"}\n  v56:u64 = call(v28)')
  .replace('call(v28,v29,v32,v58,v60)','call(v28,v29,v32,v58,v61)')+
  test+prev.slice(b)+local("paired.hepta.inc")
const shift=readFileSync(resolve(H,"experiments/hia_arm64_leaf_shift/shift.hepta.inc"),"utf8")
check(sha(shift)==="d3305ce40826059be99dd0d04f71fa4b39ac72f78483126294c641bee5ca4b49","writer")
const writer=shift.split("fn f6(")[1].split("fn f7(")[0]
const mac=local("../hia_simd_macos/bridge.hepta.inc")+src.slice(src.indexOf("\n")+1)
  .replace(/^fn f0\(/,"fn f14(")+"fn f15("+writer
const [head,...fs]=mac.trimEnd().split("\nfn f")
const apple=[head,...fs.sort((x,y)=>parseInt(x,10)-parseInt(y,10))].join("\nfn f")+"\n"
check(sha(src)==="7d189997b155350696efa3b09d7765265232f4aebc4e8f3ce974017120a5b8a1"&&sha(apple)==="5a24bc4513d6a1144afb20fae8ae7460f5d9f17559d9ff96b8b6fa4631a757a8","HIA sources")
const programs=[src,apple].map(x=>threeBufferProgram(x))
const call=(fn,plan)=>fn(Uint8Array.from(plan,c=>c.charCodeAt(0)),4096,1000000,4096,true)
const payload={},original=JSON.parse(base).m4_batch_z
for(const tag of ["m","p","q","r"]) {
  const name=tag+"4_batch_z",plan=original.plan.replace("m4_batch_z",name)
  const [elf,obj]=programs.map(f=>call(f,plan))
  const words=Array.from({length:33},(_,i)=>new DataView(elf.out.buffer).getUint32(64+i*4,true))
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
check(JSON.stringify(payload.m4_batch_z)===JSON.stringify(original),"control changed")
writeFileSync(resolve(W,"paired.json"),JSON.stringify(payload,null,2)+"\n",{flag:"wx",mode:0o600})
writeFileSync(resolve(W,"paired.hepta"),src,{flag:"wx",mode:0o600})
console.log(sha(src))
