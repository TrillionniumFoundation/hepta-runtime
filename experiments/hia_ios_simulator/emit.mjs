// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {layout} from "./mach.mjs"
import {threeBufferProgram} from "../hia_arm64_portable/portable.mjs"
import {build} from "../hia_portable_flow_targets/build.mjs"
import {assemble} from "../hia_portable_flow_targets/assemble.mjs"

const device="arm64-apple-ios16.0"
const simulator=device+"-simulator"
const ascii=s=>Uint8Array.from(s,c=>c.charCodeAt(0))
const check=(ok,stage)=>{if(!ok)throw new Error(stage)}
const variants={
  flow:["867d778742a7520bd953ad5bcb62009aee3d7ede31e1595dee223aba777d1e90",
        "479e2fc5d6904e2f21505f041be1337b95dbae83f4a4a7c5deb2ec5ecf6973f0"],
  driver:["78d23eb793bedab40eea1a8a8f33e8ebdfa0f39d0c71eda9a6bde4ed8380eb5f",
          "1c0466a248d13b14ca360488cfef4a96b2c37d057603fe0b40107d41a01fd46c"]
}

// Exact replacements in the trusted HIA source before interpreting it.
// No write to an object file or to the emitted bytes.
function apply(source,patch,key) {
  const lines=source.split("\n"), rows=patch.trimEnd().split("\n")
  check(rows.shift()==="--- a/"+key+".hepta" && rows.shift()==="+++ b/"+key+".hepta","header")
  let delta=0, after=0
  while (rows.length) {
    const match=/^@@ -(\d+),(\d+) \+(\d+),(\d+) @@$/.exec(rows.shift())
    check(match,"hunk")
    const [from,n,to,m]=match.slice(1).map(Number)
    check(from>after && to===from+delta && n>0 && m>0 && to+n-1<=lines.length,"offset")
    for (let j=0;j<n;j++) check(rows.shift()==="-"+lines[to-1+j],"source")
    const insert=rows.splice(0,m)
    check(insert.length===m && insert.every(r=>r.startsWith("+")),"change")
    lines.splice(to-1,n,...insert.map(r=>r.slice(1)))
    after=from+n-1
    delta+=m-n
  }
  return lines.join("\n")
}

function emit(src,patches,rows,digest) {
  const seen=new Set()
  const tools=build(src,digest,source=>{
    const id=digest(source)
    for (const [key,[before,after]] of Object.entries(variants)) {
      if (id!==before) continue
      check(!seen.has(key),"unique source")
      seen.add(key)
      source=apply(source,patches[key],key)
      check(digest(source)===after,"HIA variant "+key)
    }
    return threeBufferProgram(source)
  })
  check(seen.size===2,"both variants")
  const capacity=4194304
  const call=(key,bytes,work)=>tools[key](bytes,capacity,36000000,capacity,true,undefined,work)
  const object=(key,input,work)=>{
    const r=call(key,input,work)
    check(r.n>320 && r.n<=32768,"output "+key)
    return r.out.slice(0,r.n)
  }
  const packet=(tag,core)=>{
    const bytes=new Uint8Array(8+core.length)
    bytes.set(ascii(tag))
    bytes.set(core,8)
    return bytes
  }
  check(rows.length===5 && rows.map(x=>x.key).join(",")==="mix,loop,logic,late,edit","cases")
  const records=[], files={flow:[],typed:[]}
  let knownCore
  for (const row of rows) {
    const source=src[row.key]
    check(digest(source)===row.source[1],"HIA v2 fixture")
    for (const family of ["flow","typed"]) {
      // Retest the old iOS device path in these same HIA variants. This call
      // checks Core admission and the exported integer-only ABI.
      const base=assemble(tools,source,family,device,row.name)
      if (!knownCore) knownCore=base.core
      const prior=row.outputs.find(x=>x.target===device && x.family===family)
      check(base.bytes.length===prior.size && digest(base.bytes)===prior.object &&
        digest(base.code)===prior.text,"device reference")
      layout(base.bytes,1,2).locate(row.name,base.code)
      let bytes
      if (family==="flow") {
        bytes=object("flow",packet("sim16.0\n",base.core))
      } else {
        const request=ascii(simulator+"\n"+source)
        const selector=call("driver",request).n
        check(selector===((7<<8)|(simulator.length+1)),"simulator target")
        const raw=request.slice(selector&255)
        const parsed=tools.front(raw,65536,6000000,262144,true)
        check(parsed.n===base.core.length && base.core.every((b,i)=>parsed.out[i]===b),"same Core")
        const elf=object("typed",base.core)
        const work=new Uint8Array(capacity)
        work[0]=selector>>>8
        bytes=object("driver",elf,work)
      }
      const sim=layout(bytes,1,7)
      sim.locate(row.name,base.code)
      let wrongTargets=0
      for (const [candidate,platform] of [[base.bytes,7],[bytes,2]]) {
        try { layout(candidate,1,platform) }
        catch (e) { if (e.message!=="Mach-O iOS 16.0 target") throw e; wrongTargets++ }
      }
      check(wrongTargets===2,"crossed device/simulator targets")
      const wrongBody=base.code.slice()
      wrongBody[0]^=1
      let refused=0
      for (const control of [
        ()=>layout(bytes,2,7),
        ()=>sim.locate("missing_symbol",base.code),
        ()=>sim.locate(row.name,wrongBody)
      ]) {
        try { control() }
        catch (e) { if (!e.message.startsWith("Mach-O ")) throw e; refused++ }
      }
      check(refused===3,"shape controls")
      check(sim.section.size===base.code.length && bytes.length===prior.size &&
        bytes.every((b,k)=>k===192?b===7:b===base.bytes[k]),"only platform changes")
      records.push({symbol:row.name,family,source:row.source[1],core:digest(base.core),
        device:prior.object,simulator:digest(bytes),size:bytes.length,text:prior.text})
      files[family].push({symbol:row.name,bytes,body:base.code})
    }
  }
  const invalid=[simulator+"X",simulator.replace("16.0","17.0"),simulator.replace("arm64","x86_64")]
  for (const bad of invalid) {
    check(call("driver",ascii(bad+"\n"+src.mix)).n===0xffffffff,"bad selector")
  }
  check(call("flow",packet("sim16.1\n",knownCore)).n===0xffffffff,"bad tag")
  const report={schema:"hia.ios.simulator.objects.v1",device,simulator,variants,
    rejected:invalid.concat("sim16.1"),wrong_platform_checks:2*records.length,
    shape_checks:3*records.length,executed:false,records}
  return {files,report}
}

export {emit,simulator}
