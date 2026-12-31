// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {profiles,need,shape,match,request} from "./policy.mjs"

const string=JSON.stringify
function identical(value,expected,reason) {
  shape(value,Object.keys(expected),reason)
  for (const k of Object.keys(expected)) need(value[k]===expected[k],reason)
}
function bytes(s) {
  need(typeof s==="string" && s.length<=8192 && /^(?:[0-9a-f]{2})+$/.test(s),"object_hex")
  return Uint8Array.from(s.match(/../g),x=>parseInt(x,16))
}
function checkHeader(raw,profile) {
  const view=new DataView(raw.buffer,raw.byteOffset,raw.length)
  const u16=offset=>view.getUint16(offset,true)
  const u32=offset=>view.getUint32(offset,true)
  const arm=profile.arch==="arm64"
  if (profile.format==="ELF") {
    need(u32(0)===0x464c457f && u16(4)===0x0102 && u16(16)===1 &&
      u16(18)===(arm?183:62),"ELF")
  } else if (profile.format==="COFF") {
    need(u16(0)===(arm?0xaa64:0x8664) && u16(2)===1 && u16(16)===0,"COFF")
  } else {
    need(u32(0)===0xfeedfacf && u32(4)===0x0100000c && u32(12)===1 &&
         u32(184)===50 && u32(188)===24 && u32(192)===(profile.os==="ios"?2:1) &&
         u32(196)===profile.minRelease*65536,"Mach-O")
  }
}
function cHeader(name,arity) {
  need(/^[A-Za-z_][a-zA-Z0-9_]*$/.test(name) && arity>=1 && arity<=6,"signature")
  return ["#include <stdint.h>","#ifdef __cplusplus",'extern "C"',"#endif",
          "uint32_t "+name+"("+Array(arity).fill("uint32_t").join(", ")+");",""].join("\n")
}

function offline({digest,packageID,arms,x64,prior},emit) {
  function source(q) {
    const f=arms.cases.find(c=>c.name===q.symbol)
    need(f,"unknown_function")
    const sibling=prior.rows.find(r=>r.key===f.key && r.name===f.name)
    need(sibling?.core===f.core && sibling.source[1]===f.source,"core_binding")
    const input=sibling.source[q.spelling==="v1"?0:1]
    return {f,input}
  }
  function pin(f,target) {
    const arm=f.objects.find(r=>r.target===target)
    if (arm) return {object:arm.sha256,length:arm.bytes,offset:arm.offset,
                     size:f.words.length*4,text:arm.text}
    const x=x64.records.find(r=>r.target===target && r.name===f.name)
    need(x && x.key===f.key && x.plan===f.plan && x.core===f.core && x.source===f.source,
         "x86_binding")
    return {object:x.object,length:x.size,offset:64,size:x.length,text:digest(bytes(x.code))}
  }
  function schedule(q,f) {
    const rows=q.devices.map(d=>{
      let reason=match(d)
      if (!reason && pin(f,d.target).length>d.maxObjectBytes) reason="object_quota"
      return {id:d.id,target:d.target,reason}
    })
    if (q.policy==="all-or-none" && rows.some(r=>r.reason))
      for (const row of rows) row.reason??="batch_declined"
    return rows
  }
  function label(q,subject,d) {
    const {f,input}=subject
    const expected=pin(f,d.target)
    const header=cHeader(f.name,f.arity)
    const manifest={schema:"hia.offline.object.v1",packageID,recipient:d.id,
      descriptor:digest(string(d)),target:d.target,os:d.os,arch:d.arch,abi:d.abi,
      format:d.format,pipeline:d.pipeline,environment:d.environment,
      support:"link-input-only",symbol:f.name,spelling:q.spelling,source:input,core:f.core,
      plan:f.plan,header:digest(header),object:expected.object,bytes:expected.length,
      body:expected.text,bodyBytes:expected.size}
    return {manifest,header,manifestSHA256:digest(string(manifest))}
  }
  function verifyOne(q,subject,d,packet) {
    const record=label(q,subject,d)
    shape(packet,["manifest","header","manifestSHA256","hex"],"packet")
    identical(packet.manifest,record.manifest,"target_binding")
    need(packet.header===record.header && record.manifestSHA256===packet.manifestSHA256,"envelope")
    const raw=bytes(packet.hex),expected=pin(subject.f,d.target)
    need(raw.length===expected.length && raw.length<=d.maxObjectBytes,"object_size")
    checkHeader(raw,profiles.find(p=>p.target===d.target))
    const body=raw.slice(expected.offset,expected.offset+expected.size)
    need(digest(body)===expected.text && digest(raw)===expected.object,"object_identity")
    return record.manifestSHA256
  }
  function receive(input,batch) {
    const q=request(input),subject=source(q),rows=schedule(q,subject.f)
    shape(batch,["policy","rows","packets"],"batch")
    need(batch.policy===q.policy && Array.isArray(batch.rows) && batch.rows.length===rows.length &&
         Array.isArray(batch.packets),"batch")
    const hashes=[]
    for (let i=0;i<rows.length;i++) {
      identical(batch.rows[i],rows[i],"decision")
      if (rows[i].reason===null)
        hashes.push(verifyOne(q,subject,q.devices[i],batch.packets[hashes.length]))
    }
    need(batch.packets.length===hashes.length,"unexpected_packet")
    return {verified:hashes.length,declined:rows.length-hashes.length,
      manifests:hashes,objectsExecuted:0,deviceEvidence:false}
  }
  function prepare(input) {
    const q=request(input),subject=source(q),rows=schedule(q,subject.f)
    const devices=q.devices.filter((_,i)=>!rows[i].reason)
    const packets=[]
    if (devices.length) {
      const {f}=subject
      const targets=profiles.map(p=>p.target).filter(t=>devices.some(d=>d.target===t))
      const reply=emit(f.name,q.spelling,targets)
      const receipt=reply.receipt
      need(receipt.sourceSHA256===subject.input && digest(reply.source)===subject.input &&
           receipt.coreSHA256===f.core && receipt.planSHA256===f.plan,"source_binding")
      for (const d of devices) {
        const data=reply.objects.find(o=>o.target===d.target)
        const envelope=label(q,subject,d)
        need(data && data.sha256===envelope.manifest.object,"emitter_object")
        packets.push({...envelope,hex:data.hex})
      }
    }
    const batch={policy:q.policy,rows,packets}
    receive(q,batch)
    return batch
  }
  return {prepare,receive}
}

export {offline}
