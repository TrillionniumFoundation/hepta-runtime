// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync,readSync} from "node:fs"
import {createHash} from "node:crypto"
import {resolve} from "node:path"
import {fileURLToPath} from "node:url"
import {objectAssembler,targets} from "./objects.mjs"

const digest = data => createHash("sha256").update(data).digest("hex")
const inputs = JSON.parse(readFileSync(new URL("inputs.json",import.meta.url),"utf8"))
const [hepta,mode,target,...rest] = process.argv.slice(2)
const runtime = fileURLToPath(new URL("../../",import.meta.url))

function load(key) {
  const [tree,path,blob,size] = inputs[key]
  const bytes = readFileSync(resolve(tree === "runtime" ? runtime : hepta,path))
  const id = createHash("sha1").update("blob "+bytes.length+"\0").update(bytes).digest("hex")
  if (id !== blob || bytes.length !== size) throw new Error("file differs "+path)
  if (key === "source") {
    if (digest(bytes) !== "d3305ce40826059be99dd0d04f71fa4b39ac72f78483126294c641bee5ca4b49")
      throw new Error("untrusted tool")
    return bytes.toString("utf8")
  }
  return JSON.parse(bytes.toString("utf8"))
}

function readPlan() {
  const data = Buffer.alloc(4097)
  let n = 0
  while (n < data.length) {
    const count = readSync(0,data,n,data.length-n,null)
    if (count === 0) break
    n += count
  }
  if (n === data.length) throw new TypeError("plan too long")
  return data.subarray(0,n).toString("latin1")
}

if (hepta && mode === "test" && target === undefined) {
  const {referenceObject} = await import("./reference.mjs")
  const {replay} = await import("./replay.mjs")
  const data = Object.fromEntries(Object.keys(inputs).map(key => [key,load(key)]))
  const result = replay(data,objectAssembler,targets,referenceObject,digest)
  process.stdout.write(JSON.stringify(result,null,2)+"\n")
} else if (hepta && mode === "assemble" && targets.includes(target) && rest.length === 0) {
  const assemble = objectAssembler(load("source"))
  const result = assemble(target,readPlan())
  if (result.rejected) {
    process.stderr.write("HIAREG02 rejected\n")
    process.exitCode = 2
  } else process.stdout.write(result.bytes)
} else {
  process.stderr.write("usage: node run.mjs HEPTA_ROOT test | node run.mjs HEPTA_ROOT assemble TARGET\n")
  process.exitCode = 2
}
