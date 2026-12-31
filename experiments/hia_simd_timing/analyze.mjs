// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync,writeFileSync} from "node:fs"

const median=xs=>[...xs].sort((a,b)=>a-b)[Math.floor(xs.length/2)]
const span=xs=>[median(xs),Math.min(...xs),Math.max(...xs)]
const need=(b,m)=>{ if (!b) throw Error(m) }
const names=["mix","exchange","logic","saturate","z"]
const methods=["hia","cpp","rust"]
const lengths={base:131072,tail1:131073,tail2:131074,tail3:131075,offset:131072,small:2051}
const modes=["batch","batch_close"]
const hex=x=>(x>>>0).toString(16).padStart(8,"0")

// Reconstruct all row prefixes from the generator seed and a separate formula.
function signatures(id,mode,group) {
  const seed=0x8b5ad4cf ^ Math.imul(0x9e3779b9,id+1) ^ Math.imul(0x614f19b3,group+2) ^
             (mode==="batch_close"?0xa9e7cf43:0)
  let state=seed
  const draw=()=>{
    state^=state<<13
    state^=state>>>17
    state^=state<<5
    return state>>>0
  }
  const records=new Map()
  let hash=0x21ad4b85,taken=0
  for (let i=1;i<=131075;i++) {
    let a=draw(),b=draw(),c=draw(),d=draw(),e=draw(),f=draw()
    if (mode==="batch_close") { a&=1023; b=a+1; c&=31; d=c+1; e=0 }
    let y
    switch(id) {
      case 0:
        taken+=Number(a<b)
        y=a<b?Math.imul(a,b):a^b
        break
      case 1:
        taken+=c&1
        y=(c&1)?b:a
        break
      case 2: {
        const mask=(d&~c)|e,alt=mask^f,product=Math.imul(a+b,alt)
        const normal=c<d && (e<=f || f<a)
        taken+=Number(normal)
        y=normal?(b===c?alt:product):(a===b?product-d:mask)
        break
      }
      case 3:
        taken+=Number(a+b>0xffffffff)
        y=Math.min(a+b,0xffffffff)
        break
      case 4:y=Math.imul(a,65537)+b;break
    }
    hash=Math.imul(hash^y,16777619)
    if (i===2051 || i>=131072) records.set(i,[hex(seed),hex(hash),String(taken)].join("/"))
  }
  return records
}

function analyze(csv) {
  const [header,...lines]=csv.trim().split("\n")
  need(header==="name,mode,layout,group,rotation,position,method,seed,answers,taken,ops,ns","header")
  need(lines.length===3780,"sample count")
  const groups=new Map()
  for (const line of lines) {
    const [name,mode,layout,g,r,p,method,seed,answer,taken,n,time,...extra]=line.split(",")
    need(!extra.length && methods.includes(method) && /^[012]$/.test(r) && /^[012]$/.test(p) &&
          /^[0-6]$/.test(g) && n===String(lengths[layout]) &&
          Number.isSafeInteger(+time) && +time>0,"invalid sample")
    const key=[name,mode,layout,g].join("/")
    if (!groups.has(key)) groups.set(key,[])
    groups.get(key).push({method,r,p,signature:[seed,answer,taken].join("/"),ns:+time/+n})
  }
  const summary=[]
  for (const [id,name] of names.entries()) for (const mode of modes) {
    const expected=Array.from({length:7},(_,g)=>signatures(id,mode,g))
    for (const [layout,n] of Object.entries(lengths)) {
      const paired_ns=expected.map((prefix,g)=>{
        const list=groups.get([name,mode,layout,g].join("/"))
        need(list?.length===9 && list.every(r=>r.signature===prefix.get(n)),"input or result")
        need(new Set(list.map(r=>r.r+r.p)).size===9,"rotation")
        return methods.map(label=>{
          const samples=list.filter(v=>v.method===label)
          need(samples.length===3 && new Set(samples.map(s=>s.r)).size===3 &&
               new Set(samples.map(s=>s.p)).size===3,"positions")
          return median(samples.map(s=>s.ns))
        })
      })
      const ns=Object.fromEntries(methods.map((m,i)=>[m,median(paired_ns.map(a=>a[i]))]))
      summary.push({name,mode,layout,n,ns,paired_ns,
        hia_over_cpp:span(paired_ns.map(([h,c])=>h/c)),
        hia_over_rust:span(paired_ns.map(([h,,r])=>h/r)),
        hia_over_faster:span(paired_ns.map(([h,c,r])=>h/Math.min(c,r)))})
    }
  }
  return summary
}
const report=analyze(readFileSync("raw.csv","utf8"))
writeFileSync("summary.json",JSON.stringify(report,null,2)+"\n",{flag:"wx"})
const format=xs=>xs.map(x=>x.toFixed(4)).join(" ")
console.log("name mode layout | ns/row HIA C++ Rust | paired HIA/faster median min max")
for (const r of report) console.log(r.name,r.mode,r.layout,"|",format(Object.values(r.ns)),"|",format(r.hia_over_faster))
