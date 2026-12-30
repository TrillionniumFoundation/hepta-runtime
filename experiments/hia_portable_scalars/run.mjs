// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync,readSync} from "node:fs"
import {createHash} from "node:crypto"
import {resolve} from "node:path"
import {threeBufferProgram} from "../hia_arm64_portable/portable.mjs"
import {scalarPipeline,target} from "./scalar.mjs"

const digest = data => createHash("sha256").update(data).digest("hex")
const inputs = JSON.parse(readFileSync(new URL("inputs.json",import.meta.url),"utf8"))
const [hepta,mode,triple,symbol,...rest] = process.argv.slice(2)
const test = hepta && mode === "test" && triple === undefined
const emit = hepta && mode === "assemble" && triple === target && symbol && !rest.length

function load(key) {
  const [path,id,n,sha] = inputs[key]
  const bytes = readFileSync(resolve(hepta,path))
  const git = createHash("sha1").update("blob "+bytes.length+"\0").update(bytes).digest("hex")
  if (bytes.length !== n || git !== id || digest(bytes) !== sha) throw new Error("tool mismatch "+key)
  return bytes.toString("utf8")
}

function readSource() {
  const data = Buffer.alloc(8193)
  let n = 0
  while (n < data.length) {
    const count = readSync(0,data,n,data.length-n,null)
    if (!count) break
    n += count
  }
  return data.subarray(0,n).toString("latin1")
}

if (test || emit) {
  const keys = ["frontend","packet","lower","write"]
  const tools = Object.fromEntries(keys.map(k => [k,threeBufferProgram(load(k))]))
  if (test) {
    const {reference} = await import("./model.mjs")
    const {replay} = await import("./replay.mjs")
    const data = {prior:JSON.parse(load("prior"))}
    const result = replay(data,tools,scalarPipeline,reference,digest)
    process.stdout.write(JSON.stringify(result,null,2)+"\n")
  } else {
    try {
      const out = scalarPipeline(tools).assemble(readSource(),symbol)
      process.stdout.write(out.bytes)
    } catch (error) {
      process.stderr.write(error.message+"\n")
      process.exitCode = 2
    }
  }
} else {
  process.stderr.write("usage: node run.mjs HEPTA_ROOT test | node run.mjs HEPTA_ROOT assemble "+target+" SYMBOL\n")
  process.exitCode = 2
}
