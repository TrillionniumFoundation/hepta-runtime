// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync,writeFileSync} from "node:fs"
import {pathToFileURL} from "node:url"
import {resolve} from "node:path"

const median=xs=>[...xs].sort((a,b)=>a-b)[Math.floor(xs.length/2)]
const candidates=["hia","u2","u4"], columns=[0,3,4]
const ratio=(row,c)=>row[columns[c]]/Math.min(row[1],row[2])
const bound=0.98
const score=(xs)=>({median:median(xs),min:Math.min(...xs),max:Math.max(...xs),wins:xs.filter(x=>x<1).length})
function summarize(rows,names) {
  const samples=[]
  const decision=[]
  for (const name of names) {
    const group=rows.filter(v=>v.name===name)
    if (group.length!==18) throw Error("case count")
    // One choice per function based on the worst median across 18 training cells.
    const train=candidates.map((_,c)=>Math.max(...group.map(v=>
      median(v.paired_ns.slice(0,7).map(x=>ratio(x,c))))))
    const selected=train.indexOf(Math.min(...train))
    const checks=[]
    for (const {mode,layout,n,paired_ns} of group) {
      const test=paired_ns.slice(7)
      const scores=candidates.map((candidate,c)=>{
        const over=score(test.map(x=>ratio(x,c)))
        return {candidate,over,over_cpp:score(test.map(x=>x[columns[c]]/x[1])),
          over_rust:score(test.map(x=>x[columns[c]]/x[2])),
          over_original:score(test.map(x=>x[columns[c]]/x[0])),
          clear:over.median<=bound && over.max<1}
      })
      samples.push({name,mode,layout,n,scores,paired_ns})
      checks.push({mode,layout,scores})
    }
    const candidates_test=candidates.map((candidate,c)=>{
      const over=checks.map(v=>v.scores[c].over)
      return {candidate,clear:checks.filter(v=>v.scores[c].clear).length,
        worst_median:Math.max(...over.map(x=>x.median)),worst_pair:Math.max(...over.map(x=>x.max)),
        failures:checks.filter(v=>!v.scores[c].clear).map(v=>v.mode+"/"+v.layout)}
    })
    decision.push({name,train,selected:candidates[selected],candidates_test,
      consistent:candidates_test[selected].clear===checks.length})
  }
  return {decision,samples}
}

const {analyze,names}=await import(pathToFileURL(resolve("analyze.mjs")))
const rows=analyze(readFileSync("raw.csv","utf8"))
const {decision,samples}=summarize(rows,names)
const write=(file,value)=>writeFileSync(file,JSON.stringify(value,null,2)+"\n",{flag:"wx"})
write("summary.json",samples)
write("decision.json",decision)
console.log("name choice | passing holdout cells (hia u2 u4) | worst paired medians (hia u2 u4)")
for (const {name,selected,candidates_test} of decision)
  console.log(name,selected,"|",candidates_test.map(x=>x.clear).join(" "),"|",
    candidates_test.map(x=>x.worst_median.toFixed(4)).join(" "))
