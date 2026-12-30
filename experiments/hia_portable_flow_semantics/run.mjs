// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync} from "node:fs"
import {resolve} from "node:path"
import {createHash} from "node:crypto"
import {verify} from "./verify.mjs"

const digest=bytes=>createHash("sha256").update(bytes).digest("hex")
const local=filename=>readFileSync(new URL(filename,import.meta.url),"utf8")
function pinned(manifest,root) {
  const files={}
  for (const [key,[path,id,size,sha]] of Object.entries(JSON.parse(manifest))) {
    const bytes=readFileSync(root?resolve(root,path):new URL(path,import.meta.url))
    const blob=createHash("sha1").update("blob "+bytes.length+"\0").update(bytes).digest("hex")
    if (bytes.length!==size || blob!==id || digest(bytes)!==sha) throw new Error("pin "+key)
    files[key]=bytes.toString("utf8")
  }
  return files
}

if (process.argv.length!==3 || !process.argv[2])
  throw new Error("usage: node run.mjs TRUSTED_HEPTA_ROOT")
const prior=pinned(local("dependencies.json"))
const files=pinned(prior["inputs.json"],process.argv[2])
const {threeBufferProgram}=await import("../hia_arm64_portable/portable.mjs")
const {build}=await import("../hia_portable_flow_targets/build.mjs")
const {assemble}=await import("../hia_portable_flow_targets/assemble.mjs")
const tools=build(files,digest,threeBufferProgram)
const emit=(...args)=>assemble(tools,...args)
const data=verify(files,JSON.parse(prior["results.json"]),emit,digest)
const report=JSON.stringify(data,null,2)+"\n"
if (report!==local("results.json")) throw new Error("replay mismatch")
process.stdout.write(report)
