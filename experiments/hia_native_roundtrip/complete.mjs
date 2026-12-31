// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync} from "node:fs"
import {resolve} from "node:path"
import {createHash} from "node:crypto"
import {need} from "../hia_portable_platform/elf.mjs"
import {source,names} from "../hia_portable_platform/source.mjs"
import {commandSource} from "../hia_flag_native/standalone.mjs"

const digest=x=>createHash("sha256").update(x).digest("hex")
const here=p=>readFileSync(new URL(p,import.meta.url),"utf8")

// Initialize the renderer's node and recursion budgets only after its
// original size and state checks. The library version has a caller-supplied
// workspace. A standalone command receives a separate fresh workspace.
function selfRenderer(text) {
  need(digest(text)==="53ad69161318e508b2333947b459e1d7b3ce7675a2593e42c0f506a778fbb89e","renderer input")
  const marker='  v39:u64 = const() {"value":48}'
  const start=text.indexOf("block b6(v34:readbuf,v35:mutbuf,v36:mutbuf)")
  const position=text.indexOf(marker)
  need(start>0 && position>start && position-start<60,"renderer entry")
  const config=`  v415:u64 = const() {"value":48}
  v416:u64 = const() {"value":196608}
  v417:u64 = call(v36,v415,v416) {"function":"f39"}
  v418:u64 = const() {"value":56}
  v419:u64 = const() {"value":128}
  v420:u64 = call(v36,v418,v419) {"function":"f39"}`
  const result=text.slice(0,position)+config+"\n"+text.slice(position)
  need(digest(result)==="fa3252e00138fc39af4c8bb2709bef0a046cc1ee919c74ad62b053956b3a571a","renderer command")
  return result
}

function modules(root) {
  const pins=here("../hia_portable_platform/inputs.json")
  need(digest(pins)==="3a57143cb47b50442187a972d8fab3cb80c72059702c46c49dcc73b0e5e40ea2","platform pins")
  const data={}
  for (const [key,[path,,n,id]] of Object.entries(JSON.parse(pins).inputs)) {
    const bytes=readFileSync(resolve(root,path))
    need(digest(bytes)===id && bytes.length===n,"platform "+key)
    data[key]=bytes.toString("utf8")
  }
  const stream=source(data)
  need(digest(stream.join(""))==="f42080e110e266a785a01cf43ba9a076c94e71246f740eeec7e6bfd297c7b80c","platform source")
  const all=Object.fromEntries(names.map((name,i)=>[name,stream[i]]))
  all.h201=data.frontend
  all.h202=readFileSync(resolve(root,"examples/hia_bootstrap/assembly_renderer.hepta"),"utf8")
  all.v2=readFileSync(resolve(root,"examples/hia_bootstrap/assembly_v2_frontend.hepta"),"utf8")
  need(digest(all.v2)==="ef9a3980d0025299bddd42739472308ac8fea8a5c4cc0a233432a376d0bb09ad","v2 frontend")
  all.command=selfRenderer(all.h202)
  all.builder=commandSource(all.assembler,digest)
  all.wide=dedicated(all.assembler,2,16)
  all.link=dedicated(all.assembler,4,4)
  all.capacity=dedicated(all.assembler,2,16,64)
  all.check=admit(all.admission)
  all.policy=here("../hia_simd_context/select.hepta.inc")
  need(digest(all.policy)==="755dbcf7e5ce1310dc3c07cc8d42333a0f56b4c60bd9d8441a6b9621efa2397a","policy source")
  return all
}


// Only the standalone three-buffer command's memory layout changes.
// Update the data segment, input limit, copy and region endpoints together.
function dedicated(source,inputMiB,workMiB,outMiB=4) {
  need(outMiB===4 || outMiB===64,"output profile")
  need((inputMiB===2 && workMiB===16) || (inputMiB===4 && workMiB===4),"command profile")
  // Address units are 64 KiB. Keep a copy and the existing guard spacing.
  const size=16*outMiB
  const input=16*inputMiB,work=16*workMiB
  const copy=96+input,output=copy+input+1,scratch=output+size+1
  const end=scratch+work
  const first=source.indexOf("  v46:u64 = const() "+JSON.stringify({value:11796480}))
  if (first<0 || source.indexOf("11796480")!==source.lastIndexOf("11796480")) throw Error("data segment")
  let out=source.replace("11796480",String(11796480+(end-258)*65536))
  for (const [fn,v,r,before,after] of [[54,32,21,16,input],
    [55,12,25,64,size],
    [55,16,26,64,work],
    [55,48,0,112,copy],
    [55,52,1,16,input],
    [55,68,21,112,copy],
    [55,75,0,129,output],
    [55,78,1,64,size],
    [55,89,22,129,output],
    [56,8,0,194,scratch],
    [56,12,1,64,work],
    [56,28,23,194,scratch],
    [58,84,0,112,copy],
    [59,16,1,128,copy+input],
    [59,27,0,129,output],
    [59,39,1,193,output+size],
    [59,48,0,194,scratch],
    [59,60,1,258,end]]) {
    const start=out.indexOf("\nfn f"+fn+"("), stop=out.indexOf("\nend",start)
    const op=n=>"  v"+v+":u64 = const() "+JSON.stringify({value:5*2**48+r*2**32+65536+n})
    const body=out.slice(start,stop)
    if (start<0 || stop<=start || body.split(op(before)).length!==2) throw Error("startup record")
    out=out.slice(0,start)+body.replace(op(before),op(after))+out.slice(stop)
  }
  return out
}

// Expose the existing admission result as a little-endian status record.
// f76 is the unmodified former entry. f41 already writes one u64.
function admit(src) {
  const first=src.indexOf("fn f0("),second=src.indexOf("fn f1(")
  need(first>0 && second>first && !src.includes("f76("),"admission layout")
  const result=src.slice(0,first)+`fn f0(v0:readbuf,v1:mutbuf,v2:mutbuf) -> (u32) effects(read,write,trap) entry(b0)
block b0(v0:readbuf,v1:mutbuf,v2:mutbuf)
  v3:u32 = call(v0,v1,v2) {"function":"f76"}
  v4:u64 = int.cast(v3) {"mode":"wrap"}
  v5:u64 = const() {"value":0}
  v6:u64 = call(v1,v5,v4) {"function":"f41"}
  v7:u64 = const() {"value":8}
  v8:u32 = int.cast(v7) {"mode":"wrap"}
  ret(v8)
end
`+
    src.slice(second)+src.slice(first,second).replace("fn f0(","fn f76(")
  need(digest(result)==="45edf6ec5c5859d9665f54f225160b9d75d5189f385f10056d07d986b123703c","admission entry")
  return result
}

export {digest,modules,names}
