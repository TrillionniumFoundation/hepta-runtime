// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Static byte fixtures only. The method name is data, never dispatched.
import {threeBufferProgram} from "../hia_arm64_portable_inputs/core8.mjs"
import {bytes,need} from "../hia_arm64_portable_inputs/fixtures.mjs"

export const targets = [
  [
    529,
    "hia/native/runtime_mcp_protocol.hepta",
    "e740c67a6b711fc48811750233907c34607050c9d3be38a9fd1e11c4d79fb031"
  ],
  [
    535,
    "hia/native/sdk_frontend_bridge_target.hepta",
    "9eb1171290eed4267235e3e6f3b88b3b23c05812b5ec30e1c5538813dc6876be"
  ],
  [
    536,
    "hia/native/sdk_message.hepta",
    "d84d399a78e428a3505bd14258b0fb5a50cde46753551ff85703ac9094ba795d"
  ],
  [
    537,
    "hia/native/sdk_message_target.hepta",
    "3246ce5e5975851c71a4f487408f8ea5a69983f711614ea7d49d58c720be4961"
  ],
  [
    539,
    "hia/native/sdk_request_target.hepta",
    "16c49c552df4fba6c8937c85c419d3961d3905c17035e98d25544220ac22d232"
  ]
]
const ascii = new TextEncoder()
const utf8 = s => ascii.encode(s)
const exact = (a,b) => a.length===b.length && a.every((x,i) => b[i]===x)
const json = obj => utf8(JSON.stringify(obj))
const word = (dest,at,n) => new DataView(dest.buffer).setBigUint64(at,BigInt(n),true)
const fields = (...values) => {
  const a=bytes(8*values.length)
  values.forEach((x,i)=>word(a,8*i,x))
  return a
}
const canonical = obj => {
  if (Array.isArray(obj)) return obj.map(canonical)
  if (obj && typeof obj==="object")
    return Object.fromEntries(Object.keys(obj).sort().map(key=>[key,canonical(obj[key])]))
  return obj
}

// ASCII member names occur exactly once in these fixtures. Locate raw JSON
// object spans separately from the HIA results and convert to UTF-8 offsets.
function span(raw, member, expected) {
  if (expected===undefined) return [0,0]
  const label = JSON.stringify(member)
  const where = raw.indexOf(label)
  need(where>=0 && where===raw.lastIndexOf(label),"unique member")
  const from = raw.indexOf("{",raw.indexOf(":",where+label.length)+1)
  need(from>=0,"object value")
  let depth=0, string=false
  for (let i=from;i<raw.length;i++) {
    if (string && raw[i]==="\\") { i++; continue }
    if (raw[i]==='"') { string=!string; continue }
    if (string) continue
    if (raw[i]==="{") depth++
    if (raw[i]==="}" && --depth===0) {
      const body=raw.slice(from,i+1)
      need(JSON.stringify(JSON.parse(body))===JSON.stringify(expected),"member value")
      return [32+utf8(raw.slice(0,from)).length,utf8(body).length]
    }
  }
  throw new Error("end of object")
}

function response(raw,mode) {
  const {id,params}=JSON.parse(raw)
  const text=utf8(String(id)), name=utf8(params.name)
  const args=span(raw,"arguments",params.arguments), meta=span(raw,"_meta",params._meta)
  const count=utf8(raw).length
  const words=fields(0,4,0,mode,typeof id==="number"?3:4,text.length,name.length,0,5,
                     args[1]?7:0,...args,...meta,0,0,1,count,0,0,0,0,0)
  return bytes("HRJPRR02",words,text,name)
}

function segments(tag,headerSize,values,pieces) {
  const header=bytes(headerSize)
  header.set(bytes(tag,fields(...values)))
  let offset=headerSize
  const parts=[header]
  for (const [position,piece] of pieces) {
    if (piece===undefined) continue
    header.set(fields(offset,piece.length),position)
    parts.push(piece)
    offset+=piece.length
  }
  return bytes(...parts)
}

// Construct an independent expectation for both intermediate frames.
function intermediate(raw) {
  const {id,params}=JSON.parse(raw)
  const flags=Number(params._meta!==undefined)
  const tag=typeof id==="string"?2:1
  const name=utf8(params.name), args=canonical(params.arguments)
  const argument=args===undefined ? undefined : json(args)
  const metadata=json(canonical(params._meta??{}))
  const message=segments("HRCJR001",256,[1,14,3,flags,tag,tag===1?id:0],[
    [64,utf8("tools/call")],[80,json(id)],[96,metadata],[176,json(canonical(params))],
    [192,name],[208,argument]
  ])
  const request=segments("HRQPO001",160,[1,flags+(argument?2:0),1],[
    [64,json({name:params.name,arguments:args})],[80,name],[96,argument],[112,metadata]
  ])
  word(request,32,request.length)
  return {message,request}
}

const examples = [
  ["integer",7,"color.sample",{tone:"blue"}],
  ["string","7","color.sample",{tone:"blue"}],
  ["negative",-61,"blue",{},{tag:1}],
  ["zero",0,"palette",{values:[1,2,3],nested:{tone:"浅"}},{}],
  ["utf8","π","颜色",{tone:"深蓝"}],
  ["escapes",'a"b\\\nc',"ink",{text:'x"y',esc:"\\",nest:[{},[1,2,3]]}],
  ["empty-id","","shape",{}],
  ["no-arguments",19,"shape"],
  ["index-order",17,"color.sample",{x:"a",y:3},{trace:1}],
  ["text-meta",42,"shade",{a:123},{tag:"☀"}],
  ["unicode-escape","7","蓝",{tone:"green"}],
  ["sort","orange","render",{z:9,a:false,nested:{fill:null,r:255}},{label:"橙"}]
]
function fixture([label,id,name,args,meta],i) {
  const params=i===8 ? {_meta:meta,arguments:args,name} : {name,arguments:args,_meta:meta}
  const obj=i===8 ? {params,method:"tools/call",id,jsonrpc:"2.0"} :
                    {jsonrpc:"2.0",id,method:"tools/call",params}
  let raw=JSON.stringify(obj,null,i%3===1?2:0)
  if (label==="unicode-escape") raw=raw.replace('"7"','"\\u0037"').replace("蓝","\\u84dd")
  return {label,raw,mode:i%3}
}

const extent=100663296
export function exercise(read,sha) {
  const kernel=new Map()
  for (const [index,path,pin] of targets) {
    const source=read(path)
    need(sha(source)===pin,"pinned HIA "+index)
    const profile={529:"protocol",535:"front",536:"message",537:"message",539:"request"}[index]
    kernel.set(index,threeBufferProgram(source,profile))
  }
  const calls=[],agreements=[]
  function invoke(index,label,role,packet,cap=1024,workspace=extent) {
    const work=workspace===extent?workspace:bytes(workspace)
    const r=kernel.get(index)(packet,bytes(cap),work,3000000)
    const state=r.scratch
    const pages=state.pages ? Array.from(state.pages,([n,p])=>[n,sha(p)]).sort((a,b)=>a[0]-b[0]) : null
    calls.push({index,label,role,packet:sha(packet),size:[packet.length,cap,workspace],
      result:r.result,steps:r.steps,entries:r.entries,output:sha(r.output),
      state:pages?sha(JSON.stringify([state.byteLength,pages])):sha(state),pages:pages?.length??null})
    return r
  }
  const direct=(mode,body)=>bytes("HRJPRQ02",fields(mode,body.length,0),body)
  const frontend=(mode,body,m,q)=>bytes("HRQFB001",fields(mode,body.length,m.length,q.length),body,m,q)
  const allZero=a=>!a.some(Boolean)
  for (const [i,item] of examples.entries()) {
    const {label,raw,mode}=fixture(item,i)
    const body=utf8(raw), input=direct(mode,body)
    const expected=response(raw,mode), expectedMid=intermediate(raw)
    const parsed=invoke(529,label,"direct",input,8192,16384)
    need(parsed.result===192 && exact(parsed.output.subarray(0,expected.length),expected), "direct "+label)
    const source=i%2?537:536
    const message=invoke(source,label,"message",bytes("HRCJQ001",fields(1,body.length),body),1024,65536)
    const m=message.output.slice(0,message.result)
    need(exact(m,expectedMid.message) && allZero(message.output.subarray(m.length)), "message "+label)
    const request=invoke(539,label,"request",m)
    const q=request.output.slice(0,request.result)
    const params=json(canonical(JSON.parse(raw).params))
    need(exact(request.scratch.subarray(65536,65536+params.length),params),"request source")
    need(exact(q,expectedMid.request) && allZero(request.output.subarray(q.length)), "request "+label)
    const mixed=frontend(mode,body,m,q)
    const projected=invoke(535,label,"project",mixed)
    need(exact(projected.scratch.subarray(33554432,33554432+mixed.length),mixed),"retained input")
    need(projected.result===192 && exact(projected.output.subarray(0,expected.length),expected) &&
         allZero(projected.output.subarray(expected.length)), "projection "+label)
    need(exact(projected.output.subarray(0,expected.length),parsed.output.subarray(0,expected.length)),
         "independent paths "+label)
    agreements.push({label,source,mode,raw:sha(body),bytes:expected.length,record:sha(expected)})
    if (!i) {
      for (const [cap,work,kind,n] of [[8192,16383,1,16384],[6319,16384,2,6320]]) {
        const r=invoke(529,"grow-"+kind,"resize",input,cap,work)
        need(r.result===0xffffffd0 && exact(r.output,bytes("HGRWS002",fields(kind,n,0),cap-32)),
             "size request")
      }
      for (const [role,packet,n] of [["exact",mixed,expected.length],["short",mixed,expected.length-1],
                                    ["truncated",mixed.slice(0,-1),1024]]) {
        const r=invoke(535,role,role==="exact"?"capacity":"reject",packet,n)
        if (role==="exact") need(r.result===192 && exact(r.output,expected),"exact result")
        else need(r.result===(role==="short"?0xfffffffe:0xffffffff) && allZero(r.output),role)
      }
    }
  }
  for (const [data,code,flag] of [["{",1,1],["{}",0,2],["[]",0,2]]) {
    const r=invoke(529,"error-"+data,"diagnostic",direct(0,utf8(data)),8192,16384)
    const header=bytes("HRJPRR02",fields(code,0,flag),160)
    if (!code) word(header,144,data.length)
    need(r.result===192 && exact(r.output.slice(0,192),header),"diagnostic")
  }
  const bad=invoke(529,"mode","reject",direct(3,utf8("{}")),8192,16384)
  need(bad.result===0xffffffff && allZero(bad.output),"bad mode")
  const short=invoke(529,"header","reject",direct(0,utf8("{}")),31,16384)
  need(short.result===0xfffffffe && allZero(short.output),"short header")
  return {schema:"hia.portable.projection.v1",native:false,toolsInvoked:0,
          programs:kernel.size,agreements,calls}
}
