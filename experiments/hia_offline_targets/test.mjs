// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {offline} from "./route.mjs"
import {need} from "./policy.mjs"

function test(records,emit,sample) {
  const {digest,packageID}=records
  const attempts=[],errors=[],rows=[]
  const clone=x=>JSON.parse(JSON.stringify(x))
  const sender=offline(records,(name,version,targets)=>{
    const reply=emit(name,version,targets)
    attempts.push(reply.receipt.artifactSHA256)
    return reply
  })
  const reader=offline(records)
  const {devices:known}=sample
  const [edge,android,mac,ios,woa,linux,win]=known
  const all=[...known,{...android,id:"phoneC",release:36}]
  let count=0,first=null
  for (const fixture of records.arms.cases) {
    let prior=null
    for (const spelling of ["v1","v2"]) {
      const input={...sample,symbol:fixture.name,spelling,devices:all}
      const batch=sender.prepare(input)
      const receipt=reader.receive(input,clone(batch))
      need(receipt.verified===8 && !receipt.declined && !receipt.deviceEvidence,"delivery")
      const {packets}=batch
      need(packets[0].hex===packets[1].hex && packets[1].hex===packets[7].hex,"shared ELF")
      need(new Set(receipt.manifests).size===8,"recipient identity")
      if (prior) {
        need(packets.every((p,i)=>p.hex===prior[i].hex &&
          p.manifest.core===prior[i].manifest.core && p.manifest.source!==prior[i].manifest.source &&
          p.manifestSHA256!==prior[i].manifestSHA256),"source forms")
      }
      prior=packets
      rows.push({symbol:fixture.name,spelling,source:packets[0].manifest.source,
        core:packets[0].manifest.core,packetSet:digest(JSON.stringify(receipt.manifests))})
      count+=receipt.verified
      if (fixture.name===sample.symbol && spelling===sample.spelling) first=batch
    }
  }
  need(count===80 && first,"matrix")
  const invalid=[
    [{...android,os:"linux"},"os_mismatch"],
    [{...android,arch:"x86_64"},"arch_mismatch"],
    [{...android,abi:edge.abi},"abi_mismatch"],
    [{...android,release:34},"release_too_old"],
    [{...ios,release:15},"release_too_old"],
    [{...ios,environment:"simulator"},"environment_mismatch"],
    [{...ios,pipeline:"iphone-simulator-link"},"pipeline_mismatch"],
    [{...ios,intent:"install-app"},"requires_unverified_support"],
    [{...ios,format:"ELF"},"format_mismatch"],
    [{...mac,release:12},"release_too_old"],
    [{...mac,target:ios.target},"os_mismatch"],
    [{...woa,abi:"arm64ec"},"abi_mismatch"],
    [{...linux,abi:"musl"},"abi_mismatch"],
    [{...win,arch:"arm64"},"arch_mismatch"],
    [{...win,intent:"native-run"},"requires_unverified_support"],
    [{...edge,release:6},"release_not_modeled"],
    [{...linux,target:"auto"},"unknown_target"],
    [{...android,maxObjectBytes:0},"object_quota"]
  ]
  const declined=invalid.map(([d],i)=>({...d,id:"unsupported"+i}))
  const denied=sender.prepare({...sample,devices:declined})
  need(denied.packets.length===0 && denied.rows.every((r,i)=>r.reason===invalid[i][1]),"unsupported")
  const mixed={...sample,devices:[ios,...declined,win,android]}
  const blocked=sender.prepare({...mixed,policy:"all-or-none"})
  need(!blocked.packets.length && blocked.rows.filter(r=>r.reason==="batch_declined").length===3 &&
       attempts.length===10,"common refusal before emission")
  const partial=sender.prepare(mixed)
  const verified=reader.receive(mixed,partial)
  need(verified.verified===3 && verified.declined===18 && partial.packets[0].manifest.recipient===ios.id,
       "explicit subset")
  const exact={...android,maxObjectBytes:first.packets[1].manifest.bytes}
  const small={...sample,devices:[exact]}
  const only=sender.prepare(small)
  need(reader.receive(small,only).verified===1,"exact size")
  const low=sender.prepare({...sample,devices:[{...exact,maxObjectBytes:exact.maxObjectBytes-1}]})
  need(low.rows[0].reason==="object_quota" && low.packets.length===0 && attempts.length===12,"quota")
  function reject(label,reason,fn) {
    try {fn()} catch (e) {
      need(e.message===reason,label+" error: "+e.message)
      errors.push({label,reason})
      return
    }
    throw Error("accepted "+label)
  }
  reject("duplicate identity","duplicate_device",()=>sender.prepare({...sample,devices:[android,android]}))
  reject("external address","descriptor",()=>sender.prepare({...sample,devices:[{...ios,address:"unused"}]}))
  reject("missing ABI","descriptor",()=>{const d=clone(android);delete d.abi;sender.prepare({...sample,devices:[d]})})
  reject("unknown symbol","unknown_function",()=>sender.prepare({...sample,symbol:"not_a_fixture"}))
  reject("v3","spelling",()=>sender.prepare({...sample,spelling:"v3"}))
  reject("policy","policy",()=>sender.prepare({...sample,policy:"implicit"}))
  reject("invalid path","device_id",()=>sender.prepare({...sample,devices:[{...linux,id:"x/y"}]}))
  const batchRequest={...sample,devices:all}
  function tamper(label,reason,change) {
    const b=clone(first)
    change(b.packets,b.rows)
    reject(label,reason,()=>reader.receive(batchRequest,b))
  }
  tamper("same bytes wrong OS","target_binding",p=>{p[1]=p[0]})
  tamper("same bytes wrong phone","target_binding",p=>{p[1]=p[7]})
  tamper("self consistent wrong source","target_binding",p=>{
    p[0].manifest.source="0".repeat(64)
    p[0].manifestSHA256=digest(JSON.stringify(p[0].manifest))
  })
  tamper("bad declaration","envelope",p=>{p[1].header+=" "})
  tamper("changed body","object_identity",p=>{
    const h=p[0].hex
    p[0].hex=h.slice(0,128)+(h[128]==="f"?"0":"f")+h.slice(129)
  })
  tamper("Apple simulator marker","Mach-O",p=>{
    const h=p[3].hex
    p[3].hex=h.slice(0,384)+"07"+h.slice(386)
  })
  tamper("ELF machine","ELF",p=>{p[0].hex=p[5].hex.slice(0,40)+p[0].hex.slice(40)})
  tamper("COFF machine","COFF",p=>{p[4].hex=p[6].hex.slice(0,4)+p[4].hex.slice(4)})
  tamper("extra packet","unexpected_packet",p=>p.push(p[0]))
  tamper("missing packet","packet",p=>p.pop())
  tamper("changed outcome","decision",(_,r)=>{r[1].reason="decline"})
  reject("old version","target_binding",()=>reader.receive({...batchRequest,spelling:"v1"},first))
  reject("new descriptor","target_binding",()=>reader.receive({...small,devices:[android]},only))
  need(attempts.length===12,"unexpected generation")
  return {schema:"hia.offline.validation.v1",packageID,rows,deliveries:count+verified.verified+1,
    emittedBatches:attempts.length,proposalSets:digest(JSON.stringify(attempts)),
    ineligible:denied.rows.map(r=>r.reason),errors,networkCalls:0,executions:0,deviceEvidence:false}
}
export {test}
