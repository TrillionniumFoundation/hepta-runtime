// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Pure in-memory parameter validation, no access to a weight model.
import {threeBufferProgram} from "../hia_arm64_portable_inputs/core8.mjs"
import {bytes,need} from "../hia_arm64_portable_inputs/fixtures.mjs"
import {proof} from "./proof.mjs"

const path = "hia/native/weight_profiles_params.hepta"
const sourceSHA256 = "ada13eba7dbe90b7f7498f5bdaef29b0fac6d59dac763ac19d0477a3637707cb"
const utf8 = text => new TextEncoder().encode(text)
const equal = (a,b) => a.length===b.length && a.every((x,i)=>x===b[i])
const write = (a,offset,n) => new DataView(a.buffer).setBigUint64(offset,BigInt(n),true)
const u32max = 0xffffffff
const diagnostic = key => "unknown field `"+key+"`, there are no fields"

function packet(raw,corrupt) {
  const body = utf8(raw), header = bytes("HWPPQ001",16)
  write(header,8,body.length)
  write(header,16,1)
  const data = bytes(header,body)
  if (corrupt==="length") data[8]++
  if (corrupt==="version") data[16]++
  if (corrupt==="tag") data[0]++
  return data
}

// The function always returns 256 on successful serialization. A serialized
// capacity request or error is not a successful parameter validation.
function response(cap,status,required=0,message="") {
  const out = bytes(cap).fill(90)
  if (status===null) return out
  const info = utf8(message)
  out.fill(0,0,256)
  out.set(bytes("HWPPR001"))
  write(out,8,status)
  write(out,16,1)
  write(out,72,info.length)
  write(out,80,required)
  if (info.length) out.set(info,256)
  return out
}

export function analyze(read,sha) {
  const source = read(path)
  need(sha(source)===sourceSHA256,"fixture identity")
  const run = threeBufferProgram(source,"weights")
  const analysis = proof(source)
  const records = []
  function check(label,raw,{cap=512,work=66048,corrupt,expected=256,status=null,
                             required=0,message=""}={}) {
    const body = packet(raw,corrupt)
    const r = run(body,bytes(cap).fill(90),bytes(work),3000000)
    const expectedBytes = response(cap,status,required,message)
    need(r.result===expected && equal(r.output,expectedBytes), "response "+label)
    records.push({label,cap,work,expected,status,required,packet:sha(body),
                  output:sha(r.output),state:sha(r.scratch),steps:r.steps,entries:r.entries})
  }
  check("canonical","{}",{status:0})
  check("exact-header","{}",{cap:256,status:0})
  check("extra-work","{}",{work:73728,status:0})
  for (const [name,raw] of [
    ["one",'{"color":0}'],["same-key",'{"color":[false,true,null]}'],
    ["order-a",'{"b":42,"a":-1}'],["order-b",'{"a":-1,"b":42}'],
    ["empty-key",'{"":0}'],["number-key",'{"123":true}'],
    ["escaped-key",'{"\\u0061":0}'],["control-key",'{"\\n\\t":0}'],
    ["zero-key",'{"\\u0000":0}'],["literal-key",'{"颜色":null}'],
    ["escaped-unicode",'{"\\u989c\\u8272":null}'],
    ["surrogates",'{"\\ud83d\\ude03":0}'],["quote",'{"\\"":{}}']
  ]) {
    const key = Object.keys(JSON.parse(raw))[0]
    const message = diagnostic(key)
    check(name,raw,{status:1,message})
  }
  const raw = '{"x":1}', message = diagnostic("x")
  const exact = 256+utf8(message).length
  check("exact-diagnostic",raw,{status:1,cap:exact,message})
  check("short-diagnostic",raw,{status:3,cap:exact-1,required:exact})
  check("short-work",raw,{status:2,work:66047,required:66048})
  const long = '{"color":"'+"x".repeat(512)+'"}'
  const extent = 65536+packet(long).length
  check("long-short-work",long,{status:2,work:extent-1,required:extent})
  check("long-exact-work",long,{status:1,work:extent,
    message:diagnostic("color")})
  check("short-header","{}",{expected:u32max-1,cap:255})
  for (const wrong of ["tag","length","version"])
    check("wrong-"+wrong,"{}",{corrupt:wrong,expected:u32max})
  for (const [label,data] of [["between","{ }"],["prefix"," {}"],["suffix","{} "],
                              ["separator",'{"x": 0}'],["missing",'{"x":}'],["array","[]"]])
    check(label,data,{expected:u32max})

  const controls = []
  function reject(name,f) {
    try { f() } catch (e) {
      need(e instanceof Error,"unexpected failure")
      controls.push(name)
      return
    }
    throw new Error("unrejected "+name)
  }
  reject("over-work",()=>run(packet("{}"),bytes(256),bytes(73729),3000000))
  reject("wrong-profile",()=>threeBufferProgram(source,"message"))
  reject("other-source",()=>threeBufferProgram(source.replace("runtime_weight_profiles_params","other"),"weights"))
  const key = source.indexOf("\nfn f6(")
  const changed = source.slice(0,key)+source.slice(key).replace('{"value":0}','{"value":1}')
  reject("changed-field-table",()=>proof(changed))
  reject("changed-offset",()=>proof(source.replace('{"value":25}','{"value":26}')))
  const accepted = new Set(records.filter(r=>r.status===0).map(r=>r.packet))
  need(accepted.size===1,"unique accepted packet")
  return {index:615,path,sourceSHA256,native:false,analysis,controls,
          calls:records.length,uniqueAcceptedPackets:accepted.size,
          statuses:[0,1,2,3,null].map(status=>({status,count:records.filter(r=>r.status===status).length})),
          records}
}
