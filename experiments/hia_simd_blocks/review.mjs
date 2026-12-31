// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {createHash} from "node:crypto"
import {readFileSync,writeFileSync,mkdirSync} from "node:fs"
import {resolve} from "node:path"
import {pathToFileURL} from "node:url"
import {gunzipSync} from "node:zlib"
import {checks} from "../hia_simd_unroll/adapt.mjs"
import {recover} from "../hia_simd_macos/recover.mjs"
import {compare,combine,clock,decode} from "./model.mjs"

const [out,fresh,...extra]=process.argv.slice(2)
if (!out || extra.length) throw Error("node review.mjs NEW_DIR [FRESH_CAPTURE_DIR]")
const own=file=>readFileSync(new URL(file,import.meta.url),"utf8")
const old=file=>own("../hia_simd_macos/"+file)
const hash=body=>createHash("sha256").update(body).digest("hex")
const insist=(v,name)=>{if (!v) throw Error(name)}
const dir=resolve(out)
mkdirSync(dir,{mode:0o700})
const save=(name,text)=>writeFileSync(resolve(dir,name),text,{mode:0o600,flag:"wx"})
const original=own("../hia_simd_timing/analyze.mjs")
insist(hash(original)==="676037bb81710047650aab4318bb3589d016844814b4e5fb974cd6cdec347973","analyzer")
save("checks.mjs",checks(original))
const tools=await import(pathToFileURL(resolve(dir,"checks.mjs")))
const historical={},cells=[],source=JSON.parse(old("results.json"))
let template
for (const key of ["first","second","third"]) {
  const data=gunzipSync(Buffer.from(old(key+".gz.b64"),"base64"),{maxOutputLength:126000})
  const csv=recover(data,tools)
  insist(hash(csv)===source.results[key].csv,"historical input "+key)
  if (!template) template=csv
  historical[key]=clock(csv)
  cells.push(...compare(tools.analyze(csv),tools.methods,1))
}
function split(data) {
  return {small:combine(data.filter(c=>c.layout==="small")),large:combine(data.filter(c=>c.layout!=="small"))}
}
const summary={historical,old:combine(cells),oldSizes:split(cells)}
const saved=JSON.parse(own("results.json"))
const load=file=>readFileSync(resolve(fresh,file))
for(const trial of (fresh?["current"]:["current","replica"])) {
  const prefix=trial==="current"?"":"replica."
  summary[trial]={}
  const gz=fresh?load("blocks.gz"):Buffer.concat([0,1,2].map(i=>Buffer.from(own(prefix+"blocks."+i+".b64"),"base64")))
  const times=gunzipSync(gz,{maxOutputLength:252000})
  const verify=(name,data)=>{
    if (fresh) insist(load(name).equals(data),name)
    else insist(hash(data)===saved.files[trial][name].sha256 && data.length===saved.files[trial][name].bytes,name)
  }
  verify("blocks.gz",gz)
  verify("blocks.times",times)
  const [raw,single,block]=decode(template,times,tools)
  for (const [name,csv] of [["blocks.csv",raw],["calls1.csv",single],["calls64.csv",block]]) {
    verify(name,Buffer.from(csv))
    save(prefix+name,csv)
  }
  for (const [n,csv] of [[1,single],[64,block]]) {
    const records=compare(tools.analyze(csv),tools.methods,n)
    summary[trial][n]={clock:clock(csv),scores:combine(records),sizes:split(records)}
    save(prefix+"scenarios"+n+".json",JSON.stringify(records)+"\n")
  }
}
if (!fresh) insist(JSON.stringify(summary)===JSON.stringify(saved.summary),"scores")
save("totals.json",JSON.stringify(summary,null,2)+"\n")
for(const key of ["old","current","replica"]) {
  if(!summary[key]) continue
  const entries=(key==="old"?[["single",summary.old]]:[["single",summary[key][1].scores],["64",summary[key][64].scores]])
  for (const [count,scores] of entries) {
    for (const [pair,record] of Object.entries(scores))
      console.log(key,count,pair,record.cells.median,record.cells.under,record.cells.equal,record.clear)
  }
}
