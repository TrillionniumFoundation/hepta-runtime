// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {createHash} from "node:crypto"
import {readFileSync} from "node:fs"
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

const [root,mode,...args]=process.argv.slice(2)
const arities={cold:0,source:1,core:1,test:0,native:3}
if (!root || !Object.hasOwn(arities,mode) || args.length!==arities[mode])
  throw Error("usage: node run.mjs HEPTA_ROOT cold|source KEY|core KEY|test|native BUILDER ADMISSION ADMISSION_SHA256")
const pin=local("pins.json"),frozen=local("results.json")
if (digest(pin)!=="90b5e56f5473507500c129f1a4815d09fac0e3eba340d00eacb88b427ea18109" ||
    digest(frozen)!=="67c5c9b881d4f519214505df00ab6d5322f9d2899b0aade1eb450a58615a6fd2")
  throw Error("local inputs")
const files=pinned(JSON.parse(pin))
const specification=JSON.parse(files["dependencies.json"])
const runtime=pinned(specification.runtime)
const src=pinned(specification.hepta,root)
const {inputs}=JSON.parse(files.modules)
delete inputs.lean
delete inputs.ledger
const data=pinned(inputs,root)
const {pipeline,keys}=await import("./pipeline.mjs")
const ctx=pipeline(data,src,runtime,files,local("selector.hepta.inc"),digest)
if (mode==="cold") {
  const {standalone}=await import("../hia_flag_native/standalone.mjs")
  process.stdout.write(standalone(ctx.programs.builder,digest).image)
} else if (mode==="source" || mode==="core") {
  const [key]=args
  if (!keys.includes(key) && !(key==="builder" && mode==="source")) throw Error("tool key")
  if (key==="builder") {
    const {commandSource}=await import("../hia_flag_native/standalone.mjs")
    process.stdout.write(commandSource(ctx.programs.builder,digest))
  } else process.stdout.write(mode==="source"?ctx.programs[key]:ctx.convert(key).bytes)
} else if (mode==="test") {
  const {report}=ctx.check()
  if (JSON.stringify(report,null,2)+"\n"!==frozen) throw Error("interpreter replay")
  json(report)
} else {
  const {native}=await import("./native.mjs")
  json(native(ctx,...args,JSON.parse(frozen),digest))
}
