// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {createHash} from "node:crypto"
import {readFileSync,writeFileSync,mkdirSync} from "node:fs"
import {resolve} from "node:path"
import {pathToFileURL} from "node:url"
import {gunzipSync} from "node:zlib"
import {checks} from "../hia_simd_unroll/adapt.mjs"
import {recover} from "./recover.mjs"

const [command,path,source,...extra]=process.argv.slice(2)
const historical=command==="history"
if (!path || extra.length || !(historical?!source:command==="fresh" && source))
  throw Error("node audit.mjs history NEW_DIR | fresh NEW_DIR INPUT_DIR")
const h=b=>createHash("sha256").update(b).digest("hex")
const own=file=>readFileSync(new URL(file,import.meta.url),"utf8")
const saved=JSON.parse(own("results.json"))
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b)
const check=(v,key)=>{ if(!v) throw Error(key) }
const root=resolve(path)
mkdirSync(root,{mode:0o700})
const write=(file,body)=>writeFileSync(resolve(root,file),body,{mode:0o600,flag:"wx"})
const analyzer=own("../hia_simd_timing/analyze.mjs"), report=own("../hia_simd_unroll/report.mjs")
check(h(analyzer)==="676037bb81710047650aab4318bb3589d016844814b4e5fb974cd6cdec347973" &&
      h(report)==="ee5123e0b9a4bbc4f621ff11f47b4a34494ae787c1fafc00bb316f4b9a72d8d1","timing references")
write("checks.mjs",checks(analyzer))
write("report.mjs",report.split("const {analyze,names}=")[0]+"\nexport {summarize}\n")
const tools=await import(pathToFileURL(resolve(root,"checks.mjs")))
const {summarize}=await import(pathToFileURL(resolve(root,"report.mjs")))
const all=[],records={}
for (const name of ["first","second","third"]) {
  const savedRecord=saved.results[name]
  let csv
  if (historical) {
    const elapsed=gunzipSync(Buffer.from(own(name+".gz.b64"),"base64"),{maxOutputLength:126000})
    check(h(elapsed)===savedRecord.times,"time column")
    csv=recover(elapsed,tools)
    check(h(csv)===savedRecord.csv && csv.length===savedRecord.bytes,"raw CSV")
    write(name+".csv",csv)
  } else {
    csv=readFileSync(resolve(source,name+".csv"),"utf8")
  }
  const {decision,samples}=summarize(tools.analyze(csv),tools.names)
  all.push(...samples)
  write(name+".json",JSON.stringify({decision,samples})+"\n")
  const stats=decision.map(v=>({name:v.name,choice:v.selected,clear:v.candidates_test.map(x=>x.clear),
    worst:v.candidates_test.map(x=>+x.worst_median.toFixed(4)),stable:v.consistent}))
  const base=samples.filter(s=>s.layout==="base")
    .map(s=>[s.name,s.mode,...s.scores.map(x=>+x.over.median.toFixed(4))])
  records[name]={count:csv.trimEnd().split("\n").length-1,csv:h(csv),stats,base}
  if (historical) check(records[name].count===savedRecord.count &&
    same(stats,savedRecord.stats) && same(base,savedRecord.base),"held-out scores")
}
const summary={}
for (const name of [...tools.names,"all"]) {
  const items=all.filter(s=>name==="all" || s.name===name)
  summary[name]=[0,1,2].map(c=>{
    const values=items.map(s=>s.scores[c].over.median).sort((a,b)=>a-b)
    const mid=values.length/2
    return {under:values.filter(v=>v<1).length,clear:items.filter(s=>s.scores[c].clear).length,
      n:values.length,median:+((values[mid]+values[mid-1])/2).toFixed(4),
      min:+values[0].toFixed(4),max:+values.at(-1).toFixed(4)}
  })
}
if (historical) check(same(summary,saved.summary),"aggregate")
write("totals.json",JSON.stringify({records,summary},null,2)+"\n")
console.log(JSON.stringify(summary,null,2))
