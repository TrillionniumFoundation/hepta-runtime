// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync,readSync} from "node:fs"
import {createHash} from "node:crypto"
import {resolve} from "node:path"
import {build} from "./build.mjs"
import {assemble,targets} from "./assemble.mjs"

const digest = data => createHash("sha256").update(data).digest("hex")
const local = file => readFileSync(new URL(file,import.meta.url),"utf8")

function readInputs(root,manifest) {
  const inputs={}
  for (const [key,[path,id,n,sha]] of Object.entries(JSON.parse(local(manifest)))) {
    const bytes = readFileSync(root ? resolve(root,path) : new URL(path,import.meta.url))
    const git = createHash("sha1").update("blob "+bytes.length+"\0").update(bytes).digest("hex")
    if (bytes.length!==n || git!==id || digest(bytes)!==sha)
      throw new Error("tool mismatch "+key)
    inputs[key]=bytes.toString("utf8")
  }
  return inputs
}

function readSource() {
  const data = Buffer.alloc(8193)
  let n=0
  while (n<data.length) {
    const count=readSync(0,data,n,data.length-n,null)
    if (!count) break
    n+=count
  }
  return data.subarray(0,n).toString("latin1")
}

async function main([root,mode,family,target,symbol,...extras]) {
  const emit = mode==="assemble" && (family==="flow" || family==="typed") &&
    targets[family].includes(target) && symbol && !extras.length
  const test = mode==="test" && family===undefined
  if (!root || (!test && !emit))
    throw new Error("usage: node run.mjs HEPTA_ROOT test | node run.mjs HEPTA_ROOT assemble FAMILY TARGET SYMBOL\n"+
                    JSON.stringify(targets))
  const src=readInputs(root,"inputs.json")
  readInputs(null,"runtime.json")
  const {threeBufferProgram}=await import("../hia_arm64_portable/portable.mjs")
  const tools=build(src,digest,threeBufferProgram)
  if (emit) {
    const out=assemble(tools,readSource(),family,target,symbol)
    process.stdout.write(out.bytes)
  } else {
    const {replay}=await import("./check.mjs")
    const result=replay(tools,src,digest)
    const report=JSON.stringify(result,null,2)+"\n"
    if (report!==local("results.json")) throw new Error("receipt differs")
    process.stdout.write(report)
  }
}

main(process.argv.slice(2)).catch(error=>{
  process.stderr.write(error.message+"\n")
  process.exitCode=2
})
