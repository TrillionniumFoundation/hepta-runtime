// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync} from "node:fs"
import {resolve} from "node:path"
import {createHash} from "node:crypto"
import {verify} from "./verify.mjs"
import {rebuild} from "./package.mjs"

const digest=bytes=>createHash("sha256").update(bytes).digest("hex")
const local=filename=>readFileSync(new URL(filename,import.meta.url),"utf8")
function pinned(manifest,root) {
  const files={}
  for (const [key,[path,id,size,sha]] of Object.entries(manifest)) {
    const bytes=readFileSync(root?resolve(root,path):new URL(path,import.meta.url))
    const blob=createHash("sha1").update("blob "+bytes.length+"\0").update(bytes).digest("hex")
    if (bytes.length!==size || blob!==id || digest(bytes)!==sha) throw new Error("pin "+key)
    files[key]=bytes.toString("utf8")
  }
  return files
}

if (process.argv.length!==3 || !process.argv[2])
  throw new Error("usage: node run.mjs TRUSTED_HEPTA_ROOT")
const pins=JSON.parse(local("dependencies.json"))
const prior=pinned(pins.runtime)
const files=pinned(pins.hepta,process.argv[2])
const {threeBufferProgram}=await import("../hia_arm64_portable/portable.mjs")
const {inspect}=await import("../hia_portable_flow_targets/readback.mjs")
const data=rebuild(files,digest,threeBufferProgram,inspect)
const history={linux:JSON.parse(prior["linux.json"]),macos:JSON.parse(prior["macos.json"])}
const result=verify(data,digest,history)
const report=JSON.stringify(result,null,2)+"\n"
if (report!==local("results.json")) throw new Error("replay mismatch")
process.stdout.write(report)
