// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {createHash} from "node:crypto"
import {readFileSync,readSync} from "node:fs"
import {resolve} from "node:path"

const digest=x=>createHash("sha256").update(x).digest("hex")
const local=file=>readFileSync(new URL(file,import.meta.url),"utf8")
const json=x=>process.stdout.write(JSON.stringify(x,null,2)+"\n")
function pinned(inputs,root) {
  const src={}
  for (const [key,[path,id,n,sha]] of Object.entries(inputs)) {
    const bytes=readFileSync(root?resolve(root,path):new URL(path,import.meta.url))
    const blob=createHash("sha1").update("blob "+bytes.length+"\0").update(bytes).digest("hex")
    if (bytes.length!==n || id!==blob || digest(bytes)!==sha) throw Error("dependency "+key)
    src[key]=bytes.toString("utf8")
  }
  return src
}
function request() {
  const bytes=Buffer.alloc(65537)
  let n=0
  while (n<bytes.length) {
    const count=readSync(0,bytes,n,bytes.length-n,null)
    if (!count) break
    n+=count
  }
  if (n>=bytes.length) throw Error("request limit")
  const data=JSON.parse(new TextDecoder("utf8",{fatal:true}).decode(bytes.subarray(0,n)))
  if (!data || Object.keys(data).sort().join(",")!=="inlineLimit,minimumSaving,objective,plan,source,symbol")
    throw Error("request fields")
  return data
}

const [root,mode,option,...extra]=process.argv.slice(2)
const simple=["source","test","core"].includes(mode)
if (!root || extra.length || (simple?option!==undefined:
    !["report","artifact","native"].includes(mode) || !option))
  throw Error("usage: node run.mjs HEPTA_ROOT source|test|core|report TARGET|artifact TARGET|native ABI")
const deps=JSON.parse(local("dependencies.json"))
const runtime=pinned(deps.runtime)
const src=pinned(deps.hepta,root)
const ext=local("x86.hepta.inc")
if (mode==="source") {
  const {joinSource}=await import("./join.mjs")
  process.stdout.write(joinSource(src.shift,ext,digest))
} else {
  const {kit,replay,platforms}=await import("./check.mjs")
  const tools=kit(src,ext,digest)
  if (mode==="report" || mode==="artifact") {
    if (!platforms.includes(option)) throw Error("explicit target")
    const q=request()
    const {receipt,output}=tools.original(q).approve(q.plan)
    const {bytes,record}=output(option)
    if (mode==="artifact") process.stdout.write(bytes)
    else json({source:receipt.sourceSHA256,core:receipt.coreSHA256,plan:receipt.planSHA256,
      arm64Reference:receipt.artifactSHA256,record,speedMeasured:false})
  } else if (mode==="core") {
    process.stdout.write(tools.coreBytes)
  } else {
    const prior=JSON.parse(runtime["results.json"])
    const cases=JSON.parse(runtime["plans.json"]).map(p=>({source:runtime[p.symbol+".hia"],...p}))
    const {report,objects}=replay(tools,cases,prior,digest)
    const raw=JSON.stringify(report,null,2)+"\n"
    if (raw!==local("results.json") ||
      digest(raw)!=="0ad4a10eeeef75db5b809232f0a0ac2e8a0fe8e97502dd4ea793eb3b959dabe3")
      throw Error("frozen replay mismatch")
    if (mode==="test") process.stdout.write(raw)
    else {
      const {native}=await import("./native.mjs")
      json(native(option,report,objects,prior,runtime["probe.cpp"],digest))
    }
  }
}
