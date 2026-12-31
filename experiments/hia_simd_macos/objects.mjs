// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {threeBufferProgram} from "../hia_arm64_portable/portable.mjs"
import {referenceObject} from "../hia_portable_objects/reference.mjs"
import {produce} from "../hia_simd_unroll/produce.mjs"

function objects(vector,plans,bindings,bridge,shift,digest) {
  const suite=produce(vector,plans,bindings,digest)
  if (digest(shift)!=="d3305ce40826059be99dd0d04f71fa4b39ac72f78483126294c641bee5ca4b49")
    throw Error("shift source")
  const writer=shift.split("fn f6(")[1].split("fn f7(")[0]
  const output={}
  const input=JSON.parse(plans)
  const baseline=JSON.parse(bindings).cases.map(c=>({
    name:c.name,input:Uint8Array.from(input[c.name.slice(10)],x=>x.charCodeAt(0)),words:c.words.map(Number)
  }))
  for (const [source,requests] of [[vector,baseline],[suite.assembly,suite.generated]]) {
    const raw=bridge+source.slice(source.indexOf("\n")+1).replace(/^fn f0\(/,"fn f14(")+"fn f15("+writer
    const [header,...functions]=raw.trimEnd().split("\nfn f")
    const combined=[header,...functions.sort((a,b)=>parseInt(a,10)-parseInt(b,10))].join("\nfn f")+"\n"
    const run=threeBufferProgram(combined)
    for (const {name,input,words} of requests) {
      const r=run(input,4096,1000000,4096,true)
      const bytes=r.out.slice(0,r.n)
      const reference=referenceObject(2,name,words)
      if (r.n!==reference.length || !bytes.every((b,i)=>b===reference[i])) throw Error("Mach-O "+name)
      const hex=Array.from(bytes,b=>b.toString(16).padStart(2,"0")).join("")
      output[name]={sha256:digest(bytes),words,hex}
    }
  }
  return output
}
export {objects}
