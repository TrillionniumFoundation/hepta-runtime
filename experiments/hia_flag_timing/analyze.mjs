// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync,writeFileSync} from "node:fs"
const median = xs=>{
  const sorted = [...xs].sort((a,b)=>a-b)
  return sorted[Math.floor(sorted.length/2)]
}
const span = xs=>[median(xs),Math.min(...xs),Math.max(...xs)]
const need = (b,why)=>{ if (!b) throw Error(why) }
function analyze(csv) {
  const [header,...lines] = csv.trim().split("\n")
  need(header==="name,mode,group,rotation,position,method,seed,answers,taken,ops,ns","header")
  need(lines.length===2170,"timed calls")
  const groups = new Map(), checks = new Map()
  for (const line of lines) {
    const [name,mode,g,r,p,method,seed,ans,taken,n,time,...rest] = line.split(",")
    const labels = mode.startsWith("cal") ? ["ret","opaque"] : ["hia","cpp","rust"]
    const m = labels.length, key = [name,mode,g].join(":")
    need(!rest.length && labels.includes(method) && +n===131072 && Number.isSafeInteger(+time) &&
         +time>0 && Number.isInteger(+p) && +p>=0 && +p<m && Number.isInteger(+r) && +r>=0 && +r<m &&
         Number.isInteger(+taken) && +taken>=0 && +taken<=+n,"sample")
    if (!groups.has(key)) groups.set(key,[])
    groups.get(key).push({method,r,p,ns:+time/+n})
    const pair = [name,mode.replace(/^abi/,"reg"),g].join(":")
    const expected = [seed,ans,taken,n].join(",")
    if (checks.has(pair)) need(checks.get(pair)===expected,"inputs or answers "+pair)
    checks.set(pair,expected)
  }
  const out = []
  const names=["flow_mix","flow_exchange","flow_logic","flow_saturate","z"]
  for (const name of names) for (const mode of [
      "reg1","reg4","abi1","abi4","batch","batch_close","cal1","cal4"]) {
    const cal = mode.startsWith("cal")
    const labels = cal ? ["ret","opaque"] : ["hia","cpp","rust"]
    const m = labels.length
    const times = Array.from({length:7},(_,i)=>{
      const list = groups.get([name,mode,i].join(":"))
      need(list?.length===m*m && new Set(list.map(s=>s.r+"/"+s.p)).size===m*m,"rotation")
      return labels.map(label=>{
        const samples = list.filter(a=>a.method===label)
        need(samples.length===m && new Set(samples.map(s=>s.p)).size===m &&
             new Set(samples.map(s=>s.r)).size===m,"positions")
        const ns = samples.map(s=>s.ns)
        return m===2 ? (ns[0]+ns[1])/2 : median(ns)
      })
    })
    const ns = Object.fromEntries(labels.map((l,j)=>[l,median(times.map(row=>row[j]))]))
    const summary = cal ? {ret_minus_opaque:span(times.map(([a,b])=>a-b))} : {
      hia_over_cpp:span(times.map(([a,b])=>a/b)),
      hia_over_rust:span(times.map(([a,,c])=>a/c)),
      hia_over_faster:span(times.map(([a,b,c])=>a/Math.min(b,c)))
    }
    out.push({name,mode,ns,...summary,paired_ns:times})
  }
  return out
}
const out = analyze(readFileSync("raw.csv","utf8"))
writeFileSync("summary.json",JSON.stringify(out,null,2)+"\n",{flag:"wx"})
console.log("name mode ns/op (hia cpp rust or ret opaque) | paired median min max (hia/faster or ret-opaque ns/op)")
for (const v of out) {
  const pretty = xs=>xs.map(x=>x.toFixed(4)).join(" ")
  console.log(v.name,v.mode,pretty(Object.values(v.ns)),"|",pretty(v.hia_over_faster||v.ret_minus_opaque))
}
