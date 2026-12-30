// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {laboratory,LIMITS,VERSION} from "../hia_device_recovery/contract.mjs"
import {request} from "../hia_device_recovery/method.mjs"

// One preinstalled endpoint, one request ID, one fixed example. "mode" names
// closed test cases. It is not a remote caller or an authorization mechanism.
const modes=["invoke","review","disabled","endpoint","same_elf","version",
  "offer","source_byte","output_byte","mask","seed","package","abi"]
const ID=1
const scope={origin:"offline_model",execution_target:null,network:false,mobile_execution:false,
  native_execution:false}
function need(value,why) {
  if (!value) throw new Error(why)
}
function fixture(data,digest,mode) {
  need(modes.includes(mode),"case")
  const {operator,client}=laboratory(data,digest)
  const node=mode==="endpoint"?"phoneB":mode==="same_elf"?"edge":"phoneA"
  const profile={...client.describe(node).profile}
  if (mode==="package") profile.package_sha256="0".repeat(64)
  if (mode==="abi") profile.abi="other"
  const versions=mode==="offer"?["hia.local.mix.v2",VERSION]:
    mode==="version"?["hia.local.mix.v2"]:[VERSION]
  const payload={
    input_hex:mode==="source_byte"?"0181":"0180",
    output_hex:mode==="output_byte"?"7ffec1":"7ffec0",
    mask:mode==="mask"?0x123400fe:0x123400ff,
    seed:mode==="seed"?0xfffffffe:0xffffffff
  }
  const frame=request(payload,LIMITS,digest)
  // Bind the original offer, identity and full request data, not the object
  // bytes alone. Two Android endpoint labels have the very same profile.
  const binding=JSON.stringify({id:ID,node,versions,profile,
    frame_sha256:frame.frame_sha256})
  const original=node==="phoneA" && versions.length===1 && versions[0]===VERSION &&
    JSON.stringify(profile)===JSON.stringify(client.describe("phoneA").profile) &&
    frame.frame_sha256==="f9112824952938707074a0d882d05bc7b0fc56c09509ee7d140f9d2161025d9c"
  const allowed=mode==="invoke"
  function dispatch(mark,cut) {
    need(allowed && original,"approval")
    // A fresh local operator approval for this one attempt. No credentials
    // or selections survive a restart.
    const grant=operator.allow(node,{...LIMITS,calls:1})
    mark("D")
    cut("after_marker")
    const slot=client.begin({...grant,id:ID,ordinal:1,data:payload})
    need(slot.phase==="pending" && slot.frame_sha256===frame.frame_sha256,"handoff")
    mark("M")
    cut("after_model")
    const reply=client.finish(slot.id,slot.event)
    need(reply.phase==="confirmed" && reply.model_calls===1 && reply.assigned_node===node &&
      reply.requested_node===node && reply.fallback_of===null && reply.origin===scope.origin &&
      reply.execution_target===null && !reply.mobile_execution && !reply.native_execution &&
      !reply.network && reply.status_word===0,"provenance")
    return JSON.stringify({value:reply.value,output_hex:reply.output_hex,result_sha256:reply.result_sha256})
  }
  return {binding,original,allowed,dispatch}
}

function verified(answer) {
  // Independent fixed vector. A stored payload must pass the same test as
  // a fresh computation. The replay path never calls the application.
  const expected={value:249,output_hex:"7d7dc0",
    result_sha256:"97d7ea05fda7663e41e3097761e80b2044e12fb553cc0c49816b15a6c9acbc83"}
  need(answer===JSON.stringify(expected),"stored answer")
  return expected
}

function recover(store,data,digest,mode,cut,mark) {
  const req=fixture(data,digest,mode)
  const response=(phase,extra={})=>({...scope,id:ID,phase,...extra})
  const summarize=(row,review=false)=>{
    if (row && row.binding!==req.binding) return response("identity_conflict")
    if (!req.original) return response("outside_fixture")
    if (mode==="disabled") return response("operator_disabled")
    if (!row) return review?response("absent"):null
    need(["ready","claimed","confirmed"].includes(row.phase),"state")
    if (row.phase==="confirmed") {
      const value=verified(row.answer)
      if (review) return response("confirmed")
      need(req.allowed,"read approval")
      return response("confirmed",{source:"journal",...value})
    }
    need(row.answer===null,"premature result")
    if (row.phase==="claimed") return response("unconfirmed")
    return review?response("ready"):null
  }
  cut("before_prepare")
  const first=store.tx(tx=>{
    const row=tx.get(ID)
    const result=summarize(row,mode==="review")
    if (result) return result
    need(req.allowed,"prepare approval")
    if (!row) tx.insert(ID,req.binding)
    cut("prepare_open")
    return null
  })
  if (first) return first
  cut("prepared")
  // Never infer ownership from a read of claimed. Only this transaction's
  // successful ready-to-claimed transition, followed by COMMIT, gives it.
  const other=store.tx(tx=>{
    const row=tx.get(ID)
    need(row,"missing prepared request")
    const result=summarize(row)
    if (result) return result
    tx.advance(ID,req.binding,"ready","claimed",null)
    cut("claim_open")
    return null
  })
  if (other) return other
  cut("claimed")
  const answer=req.dispatch(mark,cut)
  const value=verified(answer)
  cut("after_result")
  store.tx(tx=>{
    tx.advance(ID,req.binding,"claimed","confirmed",answer)
    cut("confirm_open")
  })
  cut("confirmed")
  return response("confirmed",{source:"fresh_model",...value})
}

export {recover,modes}
