// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync} from "node:fs"
import {createHash} from "node:crypto"
import {resolve} from "node:path"
import {threeBufferProgram} from "../hia_arm64_portable/portable.mjs"
import {context,build,ascii} from "./build.mjs"
import {direct} from "./direct.mjs"
import {checks} from "./checks.mjs"

const [root,mode,target,...extra] = process.argv.slice(2)
if (!root || extra.length || ((mode==="object")!==(target!==undefined)) ||
    !["test","changes","image","stream","object","targets"].includes(mode))
  throw Error("usage: node run.mjs HEPTA_ROOT test|changes|image|stream|targets|object TARGET")
const pins = JSON.parse(readFileSync(new URL("inputs.json",import.meta.url),"utf8"))
const digest = data => createHash("sha256").update(data).digest("hex")
const data = {}
for (const [key,[path,blob,n,sha]] of Object.entries(pins.inputs)) {
  const raw = readFileSync(resolve(root,path))
  const git = createHash("sha1").update("blob "+raw.length+"\0").update(raw).digest("hex")
  if (raw.length!==n || digest(raw)!==sha || git!==blob) throw Error("untrusted "+key)
  data[key] = raw.toString("utf8")
}
const ctx = context(data,threeBufferProgram,digest)
if (mode==="stream") {
  process.stdout.write(ascii(ctx.inputs.join("")))
} else if (mode==="targets") {
  const list = ctx.driver(ascii("targets\n"),4194304,10000,4194304,true)
  if (list.n!==112) throw Error("target list")
  process.stdout.write(list.out.subarray(0,list.n))
} else if (mode==="object") {
  process.stdout.write(direct(ctx,data,threeBufferProgram,target))
} else {
  const output = build(ctx)
  if (mode==="image") process.stdout.write(output.bytes)
  else {
    const report = mode==="test" ? {...output.result,direct:direct(ctx,data,threeBufferProgram)} :
      checks(ctx,output.modules)
    process.stdout.write(JSON.stringify(report,null,2)+"\n")
  }
}
