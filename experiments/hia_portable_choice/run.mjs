// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync,readSync} from "node:fs"
import {createHash} from "node:crypto"
import {resolve} from "node:path"
import {threeBufferProgram,portableTools} from "../hia_arm64_portable/portable.mjs"
import {scalarPipeline} from "../hia_portable_scalars/scalar.mjs"
import {objectAssembler} from "../hia_portable_objects/objects.mjs"
import {chooser,target} from "./choice.mjs"
import {demo} from "./demo.mjs"

const local = file => JSON.parse(readFileSync(new URL(file,import.meta.url),"utf8"))
const digest = b => createHash("sha256").update(b).digest("hex")
function loadTools(root) {
  const data={}
  for (const [key,[path,blob,n]] of Object.entries(local("./inputs.json"))) {
    const raw=readFileSync(resolve(root,path))
    const id=createHash("sha1").update("blob "+raw.length+"\0").update(raw).digest("hex")
    if (raw.length!==n || id!==blob) throw new Error("wrong HIA input "+key)
    data[key]=raw.toString("utf8")
  }
  const commands=Object.fromEntries(["frontend","packet","lower","write"].map(k=>[k,threeBufferProgram(data[k])]))
  return {scalar:scalarPipeline(commands),diagnose:portableTools(data.diagnose,data.trial).diagnose,
          build:objectAssembler(data.shift)}
}

function read() {
  const buf=Buffer.alloc(65537)
  let n=0
  while (n<buf.length) {
    const got=readSync(0,buf,n,buf.length-n,null)
    if (!got) break
    n+=got
  }
  if (n===buf.length) throw new Error("request length")
  const q=JSON.parse(new TextDecoder("utf8",{fatal:true}).decode(buf.subarray(0,n)))
  if (!q || Object.keys(q).sort().join(" ")!=="minimumSaving objective plan source symbol")
    throw new Error("request fields")
  return q
}

const [root,action,...rest]=process.argv.slice(2)
const json=o=>process.stdout.write(JSON.stringify(o,null,2)+"\n")
if (!root || rest.length || !["describe","test","choose","artifact"].includes(action))
  throw new Error("usage: node run.mjs HEPTA describe|test|choose|artifact")
if (action==="describe") {
  json({target,returns:"one u32",parameters:"1..6 u32",operations:["const","int.{add,sub,mul}.wrap"],
    objectives:["baseline","textBytes","objectBytes"],requires:"positive savings and minimumSaving",
    scope:"single SSA block, no effects, final A64 words, no artifact execution",example:demo()})
} else {
  const lib=loadTools(root)
  if (action==="test") {
    const {replay}=await import("./test.mjs")
    const result=replay(lib)
    if (JSON.stringify(result)!==JSON.stringify(local("./results.json"))) throw new Error("receipt mismatch")
    json(result)
  } else {
    const q=read()
    const {receipt,bytes}=chooser(lib)(q)
    if (action==="artifact") process.stdout.write(bytes)
    else json({...receipt,sourceSHA256:digest(q.source),planSHA256:typeof q.plan==="string"?digest(q.plan):null,
      objectSHA256:digest(bytes)})
  }
}
