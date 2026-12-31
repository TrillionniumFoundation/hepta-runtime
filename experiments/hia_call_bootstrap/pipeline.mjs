// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {source,names} from "../hia_portable_platform/source.mjs"
import {largeBuffers} from "../hia_portable_platform_frontend/wide.mjs"
import {joinSource} from "../hia_call_targets/join.mjs"
import {kit,replay,platforms} from "../hia_call_targets/check.mjs"
import {merge} from "./merge.mjs"

const ascii=s=>Uint8Array.from(s,c=>c.charCodeAt(0))
const need=(ok,what)=>{if(!ok)throw Error(what)}
const same=(x,y)=>x.length===y.length && x.every((b,i)=>b===y[i])
const bound={
  builder:"03ab9c06aca2ee232bed73d2b58e662230eaa98cf3a134dfe5e3c51e3f76a78d",
  x64:"3f0d388da8db50be6f67ba60dec5581aa99c94eb0403a12f49ee042f171abc25",
  shift:"44bcfc9d2f71e64486380cfc5f2c03bea7c0e49381adc240a0488f8dc27c9b49",
  seven:"e3931bc704fb686d003f0ccab7f7859fe40cb443d1eca0537c67a6638e5aa537"
}
const keys=["x64","shift","seven"]

function pipeline(data,src,runtime,files,selector,digest) {
  const inputs=source(data), ledger=JSON.parse(data.receipt).modules
  need(inputs.length===11 && names[7]==="assembler","module order")
  inputs.forEach((s,i)=>need(digest(s)===ledger[names[i]].input,"module "+names[i]))
  const extra=files["x86.hepta.inc"]
  const {shift}=src, x64=joinSource(shift,extra,digest)
  const seven=merge(shift,x64,selector)
  need(digest(seven)==="1f8a21949dae8b1d82ad6720f91dac5759822bade3d5d1e9c493a7e358aca953","merge")
  const programs={builder:inputs[7],x64,shift,seven}
  const build=largeBuffers(programs.builder), front=largeBuffers(src.front), admit=largeBuffers(src.admit)
  function image(key) {
    const text=programs[key]
    const r=build(ascii(text),1048576,400000000,1048576,true)
    const bytes=r.out.slice(0,r.n)
    need(r.n===(key==="builder"?327680:131072) && digest(bytes)===bound[key],"image "+key)
    const high=Math.max(...Array.from(text.matchAll(/\bv(\d+):/g),m=>Number(m[1])))
    need(high<3520,"SSA")
    return {bytes,row:{source:digest(text),size:text.length,highestVariable:high,
      elf:digest(bytes),bytes:r.n,steps:r.steps}}
  }
  function convert(key) {
    need(keys.includes(key),"tool key")
    const f=front(ascii(programs[key]),4194304,50000000,4194304,true)
    need(f.n>0 && f.n<=f.out.length,"frontend "+key)
    const bytes=f.out.slice(0,f.n)
    return {bytes,row:{core:digest(bytes),coreBytes:f.n,frontSteps:f.steps}}
  }
  function admission(input) {
    const r=admit(input,8388608,400000000,4194304,true)
    return {admission:r.n,admitSteps:r.steps}
  }
  function requests() {
    const prior=JSON.parse(runtime["results.json"])
    const cases=JSON.parse(runtime["plans.json"]).map(p=>({source:runtime[p.symbol+".hia"],...p}))
    const tools=kit(src,extra,digest)
    const {report,objects}=replay(tools,cases,prior,digest)
    need(JSON.stringify(report,null,2)+"\n"===files["results.json"],"target proof")
    const frames=objects.map(({symbol,target,variant,bytes})=>{
      const name=platforms.indexOf(target)<2?"x64":"shift"
      const plan=variant==="agent"?cases.find(p=>p.symbol===symbol).plan:
        prior.rows.find(p=>p.symbol===symbol).suggestion
      const fixed=report.records.find(r=>r.symbol===symbol && r.variant===variant)
      need(digest(plan)===fixed.plan,"plan identity")
      const input=ascii(target+"\n"+plan)
      return {name,input,bytes,row:{symbol,target,variant,input:digest(input),object:digest(bytes)}}
    })
    need(frames.length===42 && frames.filter(f=>f.name==="x64").length===12,"frame counts")
    const invalid=[]
    for (const target of platforms) {
      const valid=frames.find(f=>f.row.target===target)
      // Every byte including the mandatory LF participates in identity.
      for (let i=0;i<=target.length;i++) {
        const bad=valid.input.slice()
        bad[i]=35
        invalid.push(bad)
      }
    }
    invalid.push(ascii(platforms[0]+"\nHIAREG02 2 no\nadd.lsl w0 w0 w1 4\nret\n"))
    return {frames,invalid}
  }
  function check(nativeAdmission) {
    const built={},rows={}
    for (const key of ["builder",...keys]) {
      const {bytes,row}=image(key)
      built[key]=bytes
      if (key==="builder") {rows[key]=row; continue}
      const c=convert(key)
      const review=nativeAdmission?nativeAdmission(c.bytes,key):admission(c.bytes)
      need(review.admission===0,"Core rejection "+key)
      rows[key]={...row,...c.row,...review}
    }
    const negative=ascii("{}")
    const refusal=nativeAdmission?nativeAdmission(negative,"invalid"):admission(negative)
    need(refusal.admission===4294967291,"admission control")
    const {frames,invalid}=requests()
    const asm=largeBuffers(seven)
    const run=input=>asm(input,1048576,1000000,1048576)
    for (const {input,bytes} of frames) {
      const emitted=run(input)
      need(!emitted.rejected && same(emitted.bytes,bytes),"joint object")
    }
    for (const input of invalid) need(run(input).rejected,"joint rejection")
    const report={schema:"hia.call.bootstrap.v1",modules:inputs.length,tools:rows,
      refusal,proof:digest(files["results.json"]),frames:frames.map(f=>f.row),
      rejections:invalid.length,applicationRuns:0,host:nativeAdmission?"linux-arm64":"interpreter"}
    return {built,frames,invalid,report}
  }
  return {programs,image,convert,check}
}
export {pipeline,keys,bound}
