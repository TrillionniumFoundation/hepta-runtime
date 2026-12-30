// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync,readSync} from "node:fs"
import {createHash} from "node:crypto"
import {resolve} from "node:path"
import {derive,profile} from "./derive.mjs"
import {merge} from "./join.mjs"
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

async function main([root,mode,target,symbol,...extras]) {
  const emit = mode==="assemble" && targets.includes(target) && symbol && !extras.length
  const test = mode==="test" && target===undefined
  if (!root || (!test && !emit))
    throw new Error("usage: node run.mjs HEPTA_ROOT test | node run.mjs HEPTA_ROOT assemble TARGET SYMBOL\n"+
                    targets.join("\n"))
  const src=readInputs(root,"inputs.json")
  const rt=readInputs(null,"runtime.json")
  if (local("command.mjs")!==derive(rt["portable.mjs"]) ||
      local("profile.mjs")!==profile(rt["scalar.mjs"])) throw new Error("adapter source changed")
  const {threeBufferProgram}=await import("../hia_arm64_portable/portable.mjs")
  const {commandProgram}=await import("./command.mjs")
  const tools={frontend:threeBufferProgram(src.frontend),
               command:commandProgram(merge(src,digest))}
  if (emit) {
    const out=assemble(tools,readSource(),target,symbol)
    process.stdout.write(out.bytes)
  } else {
    const {replay}=await import("./check.mjs")
    const result=replay(tools,JSON.parse(src.history),digest)
    const report=JSON.stringify(result,null,2)+"\n"
    if (report!==local("results.json")) throw new Error("receipt differs")
    process.stdout.write(report)
  }
}

main(process.argv.slice(2)).catch(error=>{
  process.stderr.write(error.message+"\n")
  process.exitCode=2
})
