// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {source} from "./author.mjs"
import {verifyKernel} from "./model.mjs"
import {threeBufferProgram} from "../hia_arm64_portable/portable.mjs"
import {referenceObject} from "../hia_portable_objects/reference.mjs"

const need=(ok,why)=>{if(!ok) throw Error(why)}
const ascii=s=>Uint8Array.from(s,c=>c.charCodeAt(0))
const equal=(a,b)=>a.length===b.length && a.every((v,i)=>v===b[i])
const code=bytes=>{
  const v=new DataView(bytes.buffer,bytes.byteOffset,bytes.length)
  const u=i=>v.getUint32(i,true)
  const size=u(u(40)+96)
  need(size>=4 && size<=1028 && size%4===0,"bounded text")
  return Array.from({length:size/4},(_,i)=>u(64+4*i))
}

function produce(vector,plansText,bindings,digest,objects) {
  need(digest(vector)==="34a9b711cd9ec175216fb354a3f48a11643878d2ecac39c4d3536d9f19d25f2a" &&
       digest(plansText)==="d01d4404b2832e44f3626133d3cead35016e455476f86cc30a3c3ac44fcdb340" &&
       digest(bindings)==="694f781c5795da683f7715aa6395e0be438ec54181deb289a9fad43a9f8d8f30","reference inputs")
  const plans=JSON.parse(plansText),base=JSON.parse(bindings)
  const assembly=source(vector,plans)
  need(digest(assembly)==="5706b4eb32cfce3766700c8e5ca173d700ff0087e5259248aedca9a5e6c4334b","HIA source")
  const run=threeBufferProgram(assembly),original=threeBufferProgram(vector)
  const evidence=[],generated=[]
  let refused=0,mutations=0
  for (const ref of base.cases) {
    const key=ref.name.slice(10),plan=plans[key],bytes=ascii(plan)
    need(digest(bytes)===ref.plan,"plan "+key)
    const r=original(bytes,4096,1000000,4096,true)
    const full=r.out.subarray(0,r.n)
    need(r.n===ref.objects[0].bytes && digest(full)===ref.objects[0].sha256 &&
         equal(full,referenceObject(0,ref.name,ref.words.map(Number))),"baseline bytes "+key)
    if (objects) need(equal(objects(ref.name),full),"supplied baseline "+key)
    evidence.push({name:ref.name,object:digest(full),steps:r.steps,
      ...verifyKernel(code(full),1,ref,plan)})
    for (const width of [2,4]) {
      const name="u"+width+"_batch_"+key
      const raw=plan.replace(ref.name,name),input=ascii(raw)
      const output=run(input,4096,1000000,4096,true)
      need(output.n>64 && output.n<=4096,"emission "+name)
      const obj=output.out.slice(0,output.n),words=code(obj)
      need(equal(obj,referenceObject(0,name,words)),"complete ELF "+name)
      const result=verifyKernel(words,width,ref,plan)
      evidence.push({name,object:digest(obj),steps:output.steps,...result})
      generated.push({name,input,words,obj})
      for (const bad of [raw.replace(" u"+width+"_"," u3_"),raw.replace(/v[0-7]/,"v8"),
           raw.replace("batch_","batchx"),raw.slice(0,-1),raw+"\n",plan]) {
        const refusal=run(ascii(bad),4096,1000000,4096,true)
        need(refusal.n===0xffffffff,"source refusal "+name)
        refused++
      }
      for (const [out,work] of [[4095,4096],[4096,4095]]) {
        need(run(input,out,1000000,work,true).n===0xffffffff,"limits")
        refused++
      }
      // Modify one branch, preserved register, pointer, destination, or suffix.
      for (const [i,value] of [[1,words[1]^32],[2,(words[2]&~31)|8],[2,words[2]^32],
           [2,words[2]^1],[words.length-1,0]]) {
        const bad=words.slice()
        bad[i]=value>>>0
        let rejected=false
        try {verifyKernel(bad,width,ref,plan)} catch (e) {rejected=e instanceof Error}
        need(rejected,"modified object "+name+"/"+i)
        mutations++
      }
    }
  }
  return {assembly,generated,report:{source:digest(assembly),refused,mutations,evidence}}
}

export {produce}
