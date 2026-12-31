// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {lstatSync,readFileSync} from "node:fs"
import {resolve} from "node:path"
import {pathToFileURL} from "node:url"
import {createHash} from "node:crypto"
import {need} from "./policy.mjs"
import {offline} from "./route.mjs"
import {provider} from "./rpc.mjs"
import {inventory} from "./inventory.mjs"

const digest=x=>createHash("sha256").update(x).digest("hex")
const decode=bytes=>new TextDecoder("utf-8",{fatal:true}).decode(bytes)
const local=name=>readFileSync(new URL(name,import.meta.url),"utf8")
const bounded=(file,limit)=>{
  const stat=lstatSync(file)
  need(stat.isFile() && stat.size<=limit,"file_input")
  const data=readFileSync(file)
  need(data.length===stat.size,"file_input")
  return data
}
async function stdin(limit) {
  let length=0
  const chunks=[]
  for await (const buf of process.stdin) {
    length+=buf.length
    need(length<=limit,"input_too_long")
    chunks.push(buf)
  }
  return JSON.parse(decode(Buffer.concat(chunks)))
}
async function main([root,mode,...args]) {
  const arity={prepare:0,verify:1,pick:2,test:0}
  need(root && Object.hasOwn(arity,mode) && args.length===arity[mode],
       "node run.mjs PACKAGE prepare|test|verify REQUEST|pick REQUEST ID")
  const path=name=>resolve(root,name)
  const verifiedDirs=new Set()
  const records=inventory(name=>{
    const parts=name.split("/")
    for (let i=1;i<parts.length;i++) {
      const base=parts.slice(0,i).join("/")
      if (!verifiedDirs.has(base)) {
        need(lstatSync(path(base)).isDirectory(),"package_directory")
        verifiedDirs.add(base)
      }
    }
    return bounded(path(name),1048576)
  },digest,decode)
  if (mode==="verify" || mode==="pick") {
    // The receiving path requires only pinned data. It never starts an assembler.
    const request=JSON.parse(decode(bounded(args[0],65536)))
    const batch=await stdin(524288)
    const receipt=offline(records).receive(request,batch)
    if (mode==="verify") return receipt
    const packet=batch.packets.find(p=>p.manifest.recipient===args[1])
    need(packet,"recipient_not_eligible")
    return packet
  }
  const {open}=await import(pathToFileURL(path("runtime/experiments/hia_flag_agent/open.mjs")).href)
  const {create}=await open(path("hepta"))
  const emit=provider({create,digest})
  if (mode==="prepare") return offline(records,emit).prepare(await stdin(65536))
  const {test}=await import("./test.mjs")
  const result=test(records,emit,JSON.parse(local("devices.json")))
  need(JSON.stringify(result,null,2)+"\n"===local("results.json"),"frozen_replay")
  return result
}

try {
  const result=await main(process.argv.slice(2))
  process.stdout.write(JSON.stringify(result,null,2)+"\n")
} catch (error) {
  process.stderr.write("offline targets: "+error.message+"\n")
  process.exitCode=1
}
