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
function examples() {
  const plans=JSON.parse(local("plans.json"))
  return ["score","combine","weight"].map((name,i)=>{
    if (plans[i].symbol!==name) throw Error("fixture")
    return {source:local(name+".hia"),...plans[i]}
  })
}

const [root,mode,...extra]=process.argv.slice(2)
if (!root || extra.length || !["example","test","choose","suggest","artifact","native"].includes(mode))
  throw Error("usage: node run.mjs HEPTA_ROOT example|test|choose|suggest|artifact|native")
if (mode==="example") json(examples()[0])
else {
  const deps=JSON.parse(local("dependencies.json"))
  pinned(deps.runtime)
  const src=pinned(deps.hepta,root)
  const {commands,prepare}=await import("./select.mjs")
  const tools=commands(src)
  if (mode==="test" || mode==="native") {
    const {replay}=await import("./verify.mjs")
    const {report,objects}=replay(tools,examples(),digest)
    const raw=JSON.stringify(report,null,2)+"\n"
    if (raw!==local("results.json") ||
      digest(raw)!=="a4212dfc8a4dae6cb89da4589a7e772ec0d08f165794a32cc09a0b10b7668aa4")
      throw Error("frozen replay mismatch")
    if (mode==="test") process.stdout.write(raw)
    else {
      const {native}=await import("./native.mjs")
      json(native(report,objects,digest))
    }
  } else {
    const q=request()
    const {choose}=prepare(tools,q.source,q.symbol,digest)
    if (mode==="suggest") q.plan=""
    const {receipt,bytes}=choose(q,mode==="suggest")
    if (mode==="artifact") process.stdout.write(bytes)
    else json(receipt)
  }
}
