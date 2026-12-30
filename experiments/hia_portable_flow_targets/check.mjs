// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {assemble,targets} from "./assemble.mjs"
import {inspect} from "./readback.mjs"

const cases=["mix","loop","logic","late","edit"]
const edit=["hia-asm.v2 hepta.hia.program.v8 sample","exports(z)",
  "fn z(left:u32,right:u32) -> (u32) effects() entry(e)","block e(*)",
  "  factor:u32 = const 65537","  part:u32 = int.mul.wrap(left,factor)",
  "  y:u32 = int.add.wrap(part,right)","  ret(y)","end",""].join("\n")
const need=(ok,why)=>{if(!ok) throw new Error(why)}
const equal=(a,b)=>a.length===b.length && a.every((byte,i)=>b[i]===byte)
const variants=source=>{
  const params=source.match(/fn \w+\(([^)]*)\)/)[1]
  return [source.replace("hia-asm.v2","hia-asm.v1").replace("(*)","("+params+")")
    .replace(/const (\d+)/g,'const() {"value":$1}'), source]
}

function normalize(code,index) {
  // Reverse the single-page, one-function typed platform adjustments.
  const v=new DataView(code.buffer,code.byteOffset,code.length)
  const words=Array.from({length:code.length/4},(_,i)=>v.getUint32(i*4,true))
  const win=index===4, mobile=index>0 && !win
  const prefix=win ? [0xa9bf7bfd,0x910003fd,0xd14007ff,0xf90003ff] :
    mobile ? [0xd14007ff,0xa9007bfd,0x910003fd] : [0xd14007ff,0xf90003fe]
  need(prefix.every((w,i)=>w===words[i]),"typed prologue")
  const body=words.slice(prefix.length)
  for (let i=0;i<body.length;i++) {
    if (body[i]!==0xd65f03c0) continue
    need(i>=2 && body[i-2]===(win?0x910003bf:mobile?0xa9407bfd:0xf94003fe) &&
        body[i-1]===(win?0xa8c17bfd:0x914007ff),"typed epilogue")
    body[i-2]=0xf94003fe
    body[i-1]=0x914007ff
  }
  return body
}

function runCase(tools,files,digest,key) {
  const source=key==="edit"?edit:files[key], name=source.match(/exports\((\w+)\)/)[1]
  const raw=variants(source)
  const row={key,name,source:raw.map(s=>digest(s)),core:null,history:key!=="edit",outputs:[]}
  const a=files.catalog.trimEnd().split("\n").map(line=>JSON.parse(line)).find(r=>r.source===row.source[1])
  const f=JSON.parse(files.history).items.find(r=>r.name===name)
  if (row.history) need(a && f && f.v1_sha256===row.source[0] && f.v2_sha256===row.source[1],"source pair")
  let core=null, normalized=null, body=null
  for (const [family,list] of Object.entries(targets)) {
    for (const [index,target] of list.entries()) {
      const [v1,v2]=raw.map(src=>assemble(tools,src,family,target,name))
      if (core===null) core=v1.core
      need(equal(v1.core,core) && equal(v2.core,core),"Core")
      need(equal(v1.bytes,v2.bytes),"object spelling")
      const {format,bytes,code}=v2
      const object=digest(bytes)
      if (row.history) {
        need(f.core_sha256===digest(core),"native Core")
        if (family==="typed") need(a.objects[index]===object && a.sizes[index]===bytes.length,"native typed")
        else need(f.targets[target]===object,"native flow")
      }
      if (family==="typed") {
        const words=normalize(code,index)
        if (normalized===null) normalized=words
        need(equal(normalized,words),"typed platform arithmetic")
      } else if (index<4) {
        if (!body) body=code
        need(equal(body,code),"flow ARM64")
      }
      row.outputs.push({family,target,format,size:bytes.length,object,code_bytes:code.length,
                        text:digest(code),steps:[v1.steps,v2.steps]})
    }
  }
  row.core=digest(core)
  return row
}

function refusals(tools,files) {
  const failures={}
  const reject=(key,expected,fn)=>{
    try { fn() }
    catch(error) {
      need(error.message===expected,key+" "+error.message)
      failures[key]=expected
      return
    }
    throw new Error("unexpected success "+key)
  }
  const src=files.mix, name="flow_mix", win=targets.typed[4], x64=targets.flow[5]
  const tryOne=(s=src,f="typed",t=win,n=name)=>assemble(tools,s,f,t,n)
  reject("unknown_family","family",()=>tryOne(src,"best"))
  reject("implicit_target","target",()=>tryOne(src,"typed",null))
  reject("unsupported_flow","target",()=>tryOne(src,"flow",win))
  reject("unsupported_typed","target",()=>tryOne(src,"typed",x64))
  reject("source_size","source",()=>tryOne("a".repeat(8193)))
  reject("invalid_syntax","frontend",()=>tryOne("bad\n"))
  reject("wrong_name","symbol",()=>tryOne(src,"typed",win,"missing"))
  reject("missing_export","symbol",()=>tryOne(src.replace("exports(flow_mix)\n","")))
  reject("not_u32","ABI",()=>tryOne(src.replace("a:u32","a:u64")))
  reject("unresolved_typed","admit",()=>tryOne(src.replace("ret(r)","ret(ghost)")))
  reject("unresolved_win64","x64",()=>tryOne(src.replace("ret(r)","ret(ghost)"),"flow",x64))
  for (const [family,target] of [["flow",x64],["typed",win]]) {
    const obj=tryOne(src,family,target).bytes
    reject("wrong_coff_"+family,"object COFF machine",()=>
      inspect(obj,target===win?x64:win,name,family))
    reject("truncated_"+family,"object COFF symbols",()=>inspect(obj.slice(0,-1),target,name,family))
  }
  return failures
}

function replay(tools,files,digest) {
  const rows=cases.map(key=>runCase(tools,files,digest,key))
  const failures=refusals(tools,files)
  const count=rs=>2*rs.reduce((sum,row)=>sum+row.outputs.length,0)
  const prior=count(rows.filter(row=>row.history))
  need(count(rows)===110 && prior===88 && Object.keys(failures).length===15,"coverage")
  return {targets,versions:[1,2],objects:count(rows),historical_matches:prior,
    linked:false,executed:false,failures,rows}
}

export {replay}
