// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {threeBufferProgram,portableTools} from "../hia_arm64_portable/portable.mjs"
import {targets} from "../hia_portable_objects/objects.mjs"
import {referenceObject} from "../hia_portable_objects/reference.mjs"

const ascii=s=>Uint8Array.from(s,x=>x.charCodeAt(0))
function need(ok,label) { if (!ok) throw Error(label) }
function equal(a,b) { return a.length===b.length && a.every((x,i)=>x===b[i]) }

function apply(source,patch,name) {
  const a=source.split("\n"),b=patch.trimEnd().split("\n"),out=[]
  need(b.shift()==="--- a/"+name && b.shift()==="+++ b/"+name,"patch header")
  let last=0
  while (b.length) {
    const [,x,m,y,n]=/^@@ -(\d+),(\d+) \+(\d+),(\d+) @@$/.exec(b.shift()).map(Number)
    need(x>last && m>0 && n>0,"patch order")
    out.push(...a.slice(last,x-1))
    need(out.length===y-1,"location")
    last=x-1
    for (let i=0;i<m;i++) need("-"+a[last++]===b.shift(),"patch origin")
    for (let i=0;i<n;i++) {
      const line=b.shift()
      need(line.startsWith("+"),"addition")
      out.push(line.slice(1))
    }
  }
  return out.concat(a.slice(last)).join("\n")
}

function tools(sources,patches,paths,sha) {
  const front=threeBufferProgram(sources.frontend)
  const bind=(key,output,core)=>{
    const src=apply(sources[key],patches[key],paths[key][0])
    need(sha(src)===output,"HIA tool "+key)
    const r=front(ascii(src),4194304,80000000,4194304,true)
    need(r.n>0 && r.n<4194304 && sha(r.out.slice(0,r.n))===core,"tool Core "+key)
    return src
  }
  const diagnose=portableTools(bind("diagnose",
    "2a0f3005a62743b8e424a374e7ae4fdecac96202a8ddf1b7831ad4ed7255a8b0",
    "e5cb26513f450531858a2c8a46e0e012c1aa3b29734ee88d42ae20a74231cdb1"),sources.trial).diagnose
  const write=threeBufferProgram(bind("shift",
    "a23429fe4607bbe11da018db4e09fc23ef957ba6d1a9485b83c88fe31aa27ef1",
    "b9e8a873afb4060910b597c7ecdb8f1308dc1a74bbc4d65aa13728a6e53f029b"))
  function explain(plan) {
    need(typeof plan==="string" && plan.length<=4096 && !/[^\x00-\x7f]/.test(plan),"plan")
    const result=diagnose(plan)
    if (result.code==="condition") result.advice="Use cmp or adds before reading unsigned flags."
    if (result.code==="u32" && plan.split("\n")[result.line-1]?.startsWith("ccmp.")) {
      result.code="nzcv"
      result.advice="Use a decimal NZCV fallback from 0 to 15."
    }
    if (result.flags==="cmp") result.flags="Z+C"
    return result
  }
  function assemble(target,plan) {
    need(targets.includes(target) && typeof plan==="string" &&
         plan.length<=4096 && !/[^\x00-\x7f]/.test(plan),"request")
    return write(ascii(target+"\n"+plan))
  }
  return {explain,assemble}
}

function checkPlans(backend,prior,plans,sha) {
  const cases=[],elf=[]
  for (const prev of prior.cases) {
    const {key,name,arity}=prev
    const plan=plans[key],diag=backend.explain(plan)
    need(plan.startsWith("HIAREG02 "+arity+" "+name+"\n") && diag.accepted,"symbol")
    const words=diag.words.map(Number)
    const objects=prev.objects.map(({target,offset,sizes},i)=>{
      need(target===targets[i],"target order")
      const {bytes,rejected}=backend.assemble(target,plan)
      need(!rejected && equal(bytes,referenceObject(i,name,words)),"object")
      const code=bytes.slice(offset,offset+words.length*4)
      const view=new DataView(code.buffer,code.byteOffset,code.length)
      need(words.every((w,j)=>view.getUint32(j*4,true)===w),"readback")
      if (i===0) elf.push({name,bytes})
      return {target,bytes:bytes.length,sha256:sha(bytes),offset,text:sha(code),sizes}
    })
    need(objects.length===5,"count")
    cases.push({...prev,plan:sha(plan),words:diag.words,objects})
  }
  return {cases,elf}
}

function tests({explain,assemble}) {
  const wrap=body=>"HIAREG02 2 sample\n"+body+"\nret\n"
  let positive=0,negative=0
  const check=(body,words)=>{
    const plan=wrap(body),result=explain(plan)
    need(result.accepted && equal(result.words.map(Number),words),"diagnostic "+body)
    const obj=assemble(targets[0],plan)
    need(!obj.rejected && equal(obj.bytes,referenceObject(0,"sample",words)),"encoding "+body)
    positive++
  }
  const reject=(body,code)=>{
    const p=wrap(body),r=explain(p)
    need(!r.accepted && (!code||r.code===code) && assemble(targets[0],p).rejected,"refusal "+body)
    negative++
  }
  for (const [name,k] of Object.entries({eq:0,ne:1,hs:2,lo:3,hi:8,ls:9})) {
    const op="ccmp."+name+" w1 w0 "
    for (let i=0;i<16;i++) check("cmp w0 w1\n"+op+i,[0x6b01001f,0x7a400020+(k<<12)+i,0xd65f03c0])
    reject(op+"1","condition")
    reject("tst.1 w0\n"+op+"2","condition")
    reject("cmp w1 w0\n"+op+"16","nzcv")
    reject("cmp w1 w0\n"+op+"00")
    reject("cmp w1 w0\n"+op+"-1")
    reject("cmp w1 w0\n"+op+"")
  }
  for (let i=0;i<10;i++) {
    check("adds w"+i+" w0 w1\nsat.hs w0 w"+i,[0x2b010000+i,0x5a9f3000+i*32,0xd65f03c0])
    check("adds w"+i+" w1 w0\nsel.lo w0 w0 w1",[0x2b000020+i,0x1a813000,0xd65f03c0])
  }
  reject("sat.hs w0 w1","condition")
  reject("cmp w1 w0\ntst.1 w1\nsat.hs w1 w0","condition")
  reject("adds w1 w2 w0","undefined")
  reject("adds w0 w0 w1\nsat.hs w0 w8","undefined")
  reject("cmp w0 w1\nccmp.eq w8 w1 3","undefined")
  reject("cmp w0 w1\nccmp.eq w0 w2 3","undefined")
  reject("cmp w0 w1\nccmp.al w0 w1 0")
  reject("adds w0 w0 w1 3")
  return {positive,negative}
}

export {tools,checkPlans,tests,apply}
