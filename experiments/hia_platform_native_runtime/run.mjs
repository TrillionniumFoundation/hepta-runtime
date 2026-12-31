// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {chmodSync,mkdtempSync,readFileSync,rmSync,statSync,writeFileSync} from "node:fs"
import {tmpdir} from "node:os"
import {join,resolve} from "node:path"
import {createHash} from "node:crypto"
import {gzipSync,gunzipSync} from "node:zlib"
import {threeBufferProgram} from "../hia_arm64_portable/portable.mjs"
import {need} from "../hia_portable_platform/elf.mjs"
import {corpus} from "../hia_platform_native_wide/plan.mjs"
import {replay} from "../hia_platform_native_wide/native.mjs"
import {audit} from "../hia_platform_native_wide/audit.mjs"
import {bootstrap} from "./bootstrap.mjs"
import {catalog,expected,totals} from "./catalog.mjs"
import {portable} from "./compose.mjs"
import {nativeJoins} from "./joins.mjs"
import {verifiedJoins} from "./join_audit.mjs"

const [h,r,x,action,mode,path,...extra]=process.argv.slice(2)
const preview=action==="--controls" || action==="--plan"
need(h && r && x && action && !extra.length && (mode==="pilot" || mode==="full") &&
     (preview ? !path : path),"node run.mjs H R X (--controls|--plan|--verify|G0) (pilot|full) [LOG.json.gz]")

const digest=b=>createHash("sha256").update(b).digest("hex")
const load=root=>file=>readFileSync(resolve(root,file))
const reader={h:load(h),r:load(r),x:load(x)}
const output=obj=>process.stdout.write(JSON.stringify(obj,null,2)+"\n")
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b)
function read(path,sha) {
  const bytes=readFileSync(new URL(path,import.meta.url))
  need(digest(bytes)===sha,"reference "+path)
  return JSON.parse(bytes)
}
const inputs=read("../hia_portable_platform/inputs.json",
  "3a57143cb47b50442187a972d8fab3cb80c72059702c46c49dcc73b0e5e40ea2")
const front=read("../hia_portable_platform_frontend/results.json",
  "cb9e6970e2156b5dfdc93ee40f8a2897b4d1bcd24e5eef2f6976f7efa06d45d1")
const modules=read("../hia_platform_native_wide/modules.json",
  "93fcefe27b6a8982f9fe41b03804637b19869221eac581de9480ce1b42db05a8")
const joiner=read("joiner.json","2138374f04aa0ff6561dd0294757ee5f3e8a2858e8d33fb5b5679d7a8ce3c3a5")
const data={}
for (const [key,[file,,size,hash]] of Object.entries(inputs.inputs)) {
  const bytes=reader.h(file)
  need(bytes.length===size && digest(bytes)===hash,"trusted source "+key)
  data[key]=bytes.toString("utf8")
}
const ctx=catalog(data,front,modules,reader,joiner,digest,mode)
const plan=expected(ctx)
need(same(plan,read(mode+"-expected.json",mode==="pilot" ?
  "ee2b2e1d9f8341bf8ae1565e1838e14191451e8c1c19b8fd8c3ee922396418b7" :
  "fd52b90ae162d102eac18e64652301183b0174ebab4ad9cf09fbf9744ae0d19e")),"selection and counts")
function makeJoiner() {
  const fresh=bootstrap(data,ctx.tool.raw,threeBufferProgram,digest)
  need(same(fresh.info,joiner),"joiner tools and objects")
  return fresh.joiner
}
if (action==="--controls") {
  makeJoiner()
  const checks=portable(ctx.groups,threeBufferProgram(ctx.tool.raw.toString("utf8")))
  need(same(checks,read("controls.json","b6b75a0b08269884d0bf05f9c865422729df75d48681724d6560adf22aa423d3")),
       "joiner controls")
  output(checks)
} else if (action==="--plan") {
  for (const row of [...ctx.set.entries,...ctx.set.roles]) corpus(row,row.raw??ctx.load(row.path),digest)
  output(plan)
} else {
  if (action!=="--verify") {
    need(process.platform==="linux" && process.arch==="arm64","Linux ARM64 required")
    const joinImage=makeJoiner()
    const dir=mkdtempSync(join(resolve(tmpdir()),"hia-two-repos-"))
    try {
      chmodSync(dir,0o700)
      const records=[]
      replay(ctx.set,ctx.load,action,dir,item=>records.push(item))
      const joins=nativeJoins(ctx,dir,joinImage)
      writeFileSync(path,gzipSync(JSON.stringify({mode,records,joins})),{flag:"wx",mode:0o600})
    } finally {
      rmSync(dir,{recursive:true,force:true})
    }
  }
  const limit=16*1048576
  need(statSync(path).size<=limit,"compressed log limit")
  const log=JSON.parse(gunzipSync(readFileSync(path),{maxOutputLength:limit}))
  need(log.mode===mode,"log mode")
  const stats=audit(ctx.set,ctx.load,log.records)
  const observed=totals(ctx,stats,verifiedJoins(ctx,log.joins))
  need(same(observed,plan),"observed totals")
  output(observed)
}
