// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {chmodSync,closeSync,mkdtempSync,openSync,readFileSync,rmSync,writeFileSync} from "node:fs"
import {tmpdir} from "node:os"
import {join,resolve} from "node:path"
import {createHash} from "node:crypto"
import {threeBufferProgram} from "../hia_arm64_portable/portable.mjs"
import {context} from "../hia_portable_platform/build.mjs"
import {need} from "../hia_portable_platform/elf.mjs"
import {emitModules} from "./modules.mjs"
import {prepare,plan,corpus} from "./plan.mjs"
import {audit} from "./audit.mjs"
import {controls} from "./controls.mjs"
import {prepare as front} from "../hia_portable_platform_frontend/pipeline.mjs"
import {replay} from "./native.mjs"

const [root,action,mode,path,...extra] = process.argv.slice(2)
const preview = action==="--controls" || action==="--plan" || action==="--modules"
need(root && action && !extra.length && (mode==="wide" || mode==="all") &&
     (preview ? !path : path),"node run.mjs HEPTA_ROOT (--controls|--plan|--modules|--verify|G0) (wide|all) [LOG]")
const digest = b=>createHash("sha256").update(b).digest("hex")
const load = file=>readFileSync(resolve(root,file))
const read = (file,hash)=>{
  const data = readFileSync(new URL(file,import.meta.url))
  need(digest(data)===hash,"reference "+file)
  return JSON.parse(data)
}
const pinned = read("../hia_portable_platform/inputs.json",
  "3a57143cb47b50442187a972d8fab3cb80c72059702c46c49dcc73b0e5e40ea2")
const frontend = read("../hia_portable_platform_frontend/results.json",
  "cb9e6970e2156b5dfdc93ee40f8a2897b4d1bcd24e5eef2f6976f7efa06d45d1")
const refs = read("modules.json","93fcefe27b6a8982f9fe41b03804637b19869221eac581de9480ce1b42db05a8")
const data = {}
for (const [key,[file,,size,hash]] of Object.entries(pinned.inputs)) {
  const b = load(file)
  need(b.length===size && digest(b)===hash,"trusted source "+key)
  data[key] = b.toString("utf8")
}
const matrix = load("experiments/hia_arm64_deferred/matrix.jsonl").toString("utf8")
const set = prepare(data,frontend,refs,matrix,digest,mode)
const write = obj=>process.stdout.write(JSON.stringify(obj,null,2)+"\n")

if (action==="--controls") {
  const proof=load("experiments/hia_composite_five/report.json").toString("utf8")
  write(controls(front(context(data,threeBufferProgram,digest),data,proof,threeBufferProgram),load))
} else if (action==="--modules") {
  const actual = emitModules(context(data,threeBufferProgram,digest),threeBufferProgram)
  need(JSON.stringify(actual)===JSON.stringify(refs),"V8 self-module receipts")
  write(actual)
} else if (action==="--plan") {
  for (const row of [...set.entries,...set.roles]) corpus(row,row.raw??load(row.path),digest)
  write(plan(set))
} else {
  if (action!=="--verify") {
    need(process.platform==="linux" && process.arch==="arm64","Linux ARM64 required")
    const dir=mkdtempSync(join(resolve(tmpdir()),"hia-wide-"))
    let fd
    try {
      chmodSync(dir,0o700)
      fd=openSync(path,"wx",0o600)
      replay(set,load,action,dir,item=>writeFileSync(fd,JSON.stringify(item)+"\n"))
    } finally {
      if (fd!==undefined) closeSync(fd)
      rmSync(dir,{recursive:true,force:true})
    }
  }
  const lines=readFileSync(path,"utf8")
  need(lines.endsWith("\n"),"incomplete log")
  write(audit(set,load,lines.slice(0,-1).split("\n").map(JSON.parse)))
}
