// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {threeBufferProgram} from "../hia_arm64_portable/portable.mjs"
import {referenceObject} from "../hia_portable_objects/reference.mjs"

const need=(ok,reason)=>{if (!ok) throw Error(reason)}
const ascii=s=>Uint8Array.from(s,c=>c.charCodeAt(0))
const same=(a,b)=>a.length===b.length && a.every((x,i)=>x===b[i])
const u32=x=>x>>>0

// The reference only accepts the fixed plans. The assembler parses its own
// text in HIA. The reference emits neither the benchmark input nor its ELF.
function gnu(plan) {
  const [header,...lines]=plan.trimEnd().split("\n")
  const [,arity,name]=header.split(" ")
  const result=lines.pop().split(" ")[1].slice(1)
  const ops=lines.map(line=>{
    const [mn,...args]=line.split(" ")
    const [op,bits]=mn.split(".")
    const ty=["eor","orr","and","bic","bsl"].includes(op)?".16b":".4s"
    return op+" "+args.map(x=>x+ty).join(", ")+(bits?", #"+bits:"")
  })
  const body=(width,step)=>[
    ...Array.from({length:Number(arity)},(_,i)=>"ldr "+width+i+", [x"+i+"], #"+step),
    ...ops,"str "+width+result+", [x6], #"+step]
  return [".text",".p2align 2",".global "+name,name+":",
    "cmp x7, #4","b.lo 2f","1:",...body("q",16),
    "sub x7, x7, #4","cmp x7, #4","b.hs 1b",
    "2:","cbz x7, 4f","3:",...body("s",4),
    "subs x7, x7, #1","b.ne 3b","4:","ret",""].join("\n")
}

function check(tool,plans,bindings,hash) {
  const run=threeBufferProgram(tool)
  const fixtures=[]
  let accepted=0,refused=0
  for (const entry of bindings.cases) {
    const {name,params,plan:pin,words,objects:[meta]}=entry
    const plan=plans[name.slice("hia_batch_".length)]
    need(hash(plan)===pin && plan.startsWith("HIAVEC01 "+params+" "+name+"\n"),"plan")
    const obj=run(ascii(plan))
    need(!obj.rejected && obj.bytes.length===meta.bytes && hash(obj.bytes)===meta.sha256,"object")
    const text=obj.bytes.slice(64,64+words.length*4)
    need(hash(text)===meta.text && same(obj.bytes,referenceObject(0,name,words.map(Number))),"layout")
    const prior=new Uint8Array(4104).fill(0xc5)
    const rerun=run(ascii(plan),4104,1000000,0,true,prior)
    need(rerun.n===meta.bytes && same(rerun.out.subarray(0,rerun.n),obj.bytes) &&
      rerun.out.subarray(2048).every(x=>x===0xc5),"seeded output")
    fixtures.push({name,plan,bytes:obj.bytes,text,assembly:gnu(plan)})
    accepted++
  }
  const tryPlan=(plan,yes,cap=4096)=>{
    const actual=run(ascii(plan),cap)
    need(actual.rejected!==yes,JSON.stringify(plan.slice(0,150)))
    if (yes) accepted++
    else refused++
  }
  const head="HIAVEC01 2 x\n", end="ret v0\n"
  for (let i=0;i<32;i++) {
    const v="v"+i
    tryPlan(head+"eor "+v+" v0 v1\nret "+v+"\n",i<8 || i>=16)
    if (i>=2) tryPlan(head+"bsl "+v+" v1 v0\nret "+v+"\n",false)
  }
  for (const op of ["and","orr","bic","bsl","eor","cmhi","cmhs","cmeq","mul","sub","add"])
    tryPlan(head+op+" v0 v0 v1\n"+end,true)
  for (const op of ["sshr.31","shl.31","shl.16"])
    tryPlan(head+op+" v1 v0\n"+end,true)
  const operation="add v0 v0 v1\n"
  for (const m of [0,1,63,64,65]) tryPlan(head+operation.repeat(m)+end,m<=64)
  for (const bad of ["",end,"ret v01\n","ret v32\n","ret v-1\n","ret v2\n","ret v0",
    "ret  v0\n","ret v0 \n","ret v0\r\n","ret v0\n\n","ret v0\u0000","ret v0\nret v0\n",
    "add v2 v0 v2\n"+end,"and v0 v0\n"+end,"shr.65 v0 v0\n"+end,"a\u0000dd v0 v0 v1\n"+end,
    "shl.31 v0 v0 v1\n"+end,"shl.32 v0 v0\n"+end,"sadd v0 v0 v1\n"+end,
    "add v0 v99 v1\n"+end,"add v0 v16 v1\n"+end,"add v0 v0 v6\n"+end,
    "add v0 v0 v01\n"+end,"add v0 v0 v1 " +end,"add v2 v1 v0\nret v3\n"])
    if (bad!==end) tryPlan(head+bad,false)
  for (const name of ["A","a0_","z".repeat(63),"z".repeat(64),"","_x","2z","A-B"])
    tryPlan("HIAVEC01 2 "+name+"\n"+end,/^[a-zA-Z][a-zA-Z0-9_]{0,62}$/.test(name))
  for (let p=0;p<10;p++) tryPlan("HIAVEC01 "+p+" x\n"+end,p>0 && p<=6)
  for (const cap of [0,1,4095,4096]) tryPlan(head+end,cap===4096,cap)
  for (const plan of ["","HIAVEC02 2 x\n"+end,head+end+"x".repeat(2048),
    "HIAVEC01\t2 x\n"+end,"HIAVEC01 2\tx\n"+end]) tryPlan(plan,false)
  return {fixtures,accepted,refused}
}
export {check,gnu}
