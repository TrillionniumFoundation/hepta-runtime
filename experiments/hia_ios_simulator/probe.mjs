// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync} from "node:fs"
import {createHash} from "node:crypto"
import {resolve} from "node:path"

const digest=data=>createHash("sha256").update(data).digest("hex")
const local=file=>readFileSync(new URL(file,import.meta.url),"utf8")
function readInputs(manifest,root) {
  const result={}
  for (const [key,[path,id,n,sha]] of Object.entries(JSON.parse(manifest))) {
    const bytes=readFileSync(root?resolve(root,path):new URL(path,import.meta.url))
    const git=createHash("sha1").update("blob "+bytes.length+"\0").update(bytes).digest("hex")
    if (git!==id || n!==bytes.length || digest(bytes)!==sha) throw Error("fixture changed "+key)
    result[key]=bytes.toString("utf8")
  }
  return result
}

const [root,mode,...extra]=process.argv.slice(2)
if (!root || extra.length || !["objects","link","simulate"].includes(mode))
  throw Error("usage: node probe.mjs TRUSTED_HEPTA_ROOT objects|link|simulate")
const support=readInputs(local("dependencies.json"))
const src=readInputs(support["inputs.json"],root)
src.edit=support["z.hia"]
const patches={flow:local("flow.patch"),driver:local("driver.patch")}
const {emit,simulator}=await import("./emit.mjs")
const {files,report}=emit(src,patches,JSON.parse(support["results.json"]).rows,digest)
const replay=JSON.stringify(report,null,2)+"\n"
if (replay!==local("objects.json")) throw Error("objects changed")
if (mode==="objects") process.stdout.write(replay)
else {
  const {exercise}=await import("./apple.mjs")
  const outcome=exercise(files,support["probe.cpp"],simulator,mode,digest)
  process.stdout.write(JSON.stringify({...outcome,objects_sha256:digest(replay)},null,2)+"\n")
}
