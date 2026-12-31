// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync,writeFileSync} from "node:fs"
import {resolve} from "node:path"
import {createHash} from "node:crypto"
import {referenceObject} from "../hia_portable_objects/reference.mjs"
import {generate} from "./generate.mjs"

const [objects,bindings,out,...rest] = process.argv.slice(2)
const need = (ok,msg)=>{ if (!ok) throw Error(msg) }
need(objects && bindings && out && !rest.length,"prepare.mjs OBJECT_DIR BINDINGS OUT")
const sha = x=>createHash("sha256").update(x).digest("hex")
const local = (name,hash)=>{
  const s = readFileSync(new URL("../hia_flow_plans/"+name,import.meta.url),"utf8")
  need(sha(s)===hash,"original "+name)
  return s
}
const original = JSON.parse(local("bindings.json","5784d282b7b91eb47bfa97a5d06a5a2d301f231bb3fd2e633c5710ef7dc22b76"))
const cpp = local("controls.cpp","c9e2ad3ff756a2874de652f2f00562e0b0020784b8f797a8cd161e63daf100b1")
const rust = local("controls.rs","95ed1921e5f9f5fa6c8d2d2dd8f3868dc44cbb47f2a622a01608e0c953ccbddb")
const raw = readFileSync(bindings,"utf8")
const cases = JSON.parse(raw).cases
const put = (file,bytes)=>writeFileSync(resolve(out,file),bytes,{flag:"wx"})
const items = [], verified = []
need(cases.length===5,"exactly five bindings")
for (const ref of original.cases) {
  const {name,key,arity,source,core} = ref
  const c = cases.find(c=>c.name===name)
  need(c && c.key===key && c.arity===arity && c.source===source && c.core===core &&
       JSON.stringify(c.program)===JSON.stringify(ref.program),"source/Core "+name)
  const expected = ref.words.map(Number)
  if (key==="late") expected.splice(0,5,0x2b010000,0x5a9f3000,0xd65f03c0)
  if (key==="logic") expected.splice(10,7,0x6b05009f,0x7a4080a0,0x7a433042,0x1a8630e0,0xd65f03c0)
  need(expected.length===c.words.length && expected.every((w,i)=>w===Number(c.words[i])),"plan "+name)
  const refObject = referenceObject(0,name,expected)
  const o = readFileSync(resolve(objects,name+".o"))
  const item = c.objects[0]
  need(item.target==="aarch64-unknown-linux-gnu" && item.offset===64 &&
       o.length===item.bytes && sha(o)===item.sha256 && o.length===refObject.length &&
       o.every((b,i)=>b===refObject[i]),"complete object "+name)
  const body = o.subarray(64,64+4*expected.length)
  const view = new DataView(body.buffer,body.byteOffset,body.length)
  const words = expected.map((_,i)=>view.getUint32(i*4,true))
  need(sha(body)===item.text && words.at(-1)===0xd65f03c0 &&
       words.every((w,i)=>w===expected[i]),"readback "+name)
  put(name+".o",o)
  verified.push({name,arity,source,core,plan:c.plan,bytes:o.length,object:sha(o),
                 text:sha(body),words:words.map(w=>"0x"+w.toString(16).padStart(8,"0"))})
  items.push({name,key,arity,body:words.slice(0,-1)})
}
put("controls.cpp",cpp)
put("controls.rs",rust)
put("verified.json",JSON.stringify({bindings:sha(raw),verified},null,2)+"\n")
for (const [path,s] of Object.entries(generate(items,cpp,rust))) put(path,s)
