// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync,writeFileSync} from "node:fs"
import {resolve} from "node:path"
import {createHash} from "node:crypto"
import {referenceObject} from "../hia_portable_objects/reference.mjs"
import {items,generate} from "./generate.mjs"

const [objects,bindings,out,...rest]=process.argv.slice(2)
const need=(ok,msg)=>{ if (!ok) throw Error(msg) }
need(objects && bindings && out && !rest.length,"prepare.mjs OBJECT_DIR BINDINGS OUT")
const sha=x=>createHash("sha256").update(x).digest("hex")
const local=(name,hash)=>{
  const source=readFileSync(new URL("../hia_flow_plans/"+name,import.meta.url),"utf8")
  need(sha(source)===hash,"controls "+name)
  return source
}
const cpp=local("controls.cpp","c9e2ad3ff756a2874de652f2f00562e0b0020784b8f797a8cd161e63daf100b1")
const rust=local("controls.rs","95ed1921e5f9f5fa6c8d2d2dd8f3868dc44cbb47f2a622a01608e0c953ccbddb")
const raw=readFileSync(bindings,"utf8")
need(sha(raw)==="694f781c5795da683f7715aa6395e0be438ec54181deb289a9fad43a9f8d8f30","trusted bindings")
const {cases}=JSON.parse(raw)
need(Array.isArray(cases) && cases.length===items.length,"exactly five objects")
const put=(name,bytes)=>writeFileSync(resolve(out,name),bytes,{flag:"wx"})
const verified=[]
for (const [key,arity,count] of items) {
  const name="hia_batch_"+key
  const c=cases.find(item=>item.name===name)
  need(c && Array.isArray(c.words) && c.words.length===count &&
       c.words.every(w=>/^0x[0-9a-f]{8}$/.test(w)),"words "+name)
  const model=referenceObject(0,name,c.words.map(Number))
  const obj=readFileSync(resolve(objects,name+".o")), item=c.objects[0]
  need(item.target==="aarch64-unknown-linux-gnu" && item.offset===64 && item.bytes===obj.length &&
       sha(obj)===item.sha256 && model.length===obj.length &&
       model.every((b,i)=>obj[i]===b),"trusted ELF "+name)
  const body=obj.subarray(64,64+4*c.words.length)
  const v=new DataView(body.buffer,body.byteOffset,body.length)
  need(sha(body)===item.text && c.words.at(-1)==="0xd65f03c0" &&
       c.words.every((w,i)=>v.getUint32(4*i,true)===Number(w)),"instructions "+name)
  put(name+".o",obj)
  verified.push({name,key,arity,bytes:obj.length,object:sha(obj),text:sha(body),words:c.words})
}
put("verified.json",JSON.stringify({bindings:sha(raw),verified},null,2)+"\n")
for (const [path,bytes] of Object.entries(generate(cpp,rust))) put(path,bytes)
