// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {laboratory,LIMITS,VERSION} from "./contract.mjs"

const example={input_hex:"0180",output_hex:"7ffec0",mask:0x123400ff,seed:0xffffffff}
const retryData={input_hex:"0080ff",output_hex:"f10c4da8",mask:255,seed:0xfffffff0}
const inventory=["desk","studio","edge","phoneA","phoneB","tablet"]
const future="hia.local.mix.v2"
function need(ok,msg) { if (!ok) throw new Error(msg) }
function same(a,b) { return JSON.stringify(a)===JSON.stringify(b) }
function invoke(grant,id=1,ordinal=1,data=example) {return {...grant,id,ordinal,data}}
function noPayload(r) {
  return !("value" in r || "result_sha256" in r || "output_hex" in r)
}
function provenance(r) {
  need(r.origin==="offline_model" && r.network===false && r.execution_target===null &&
       r.native_execution===false && r.mobile_execution===false,"evidence")
}

// Regenerate the wire inputs used by hia_local_device_contract/verify_host.py.
// Stored host records provide only an independent comparison after calculation.
function vectors() {
  const rows=[retryData,retryData,example,{input_hex:"",output_hex:"",mask:0,seed:0}]
  function data(n,m,c) {
    return Array.from({length:n},(_,i)=>((m*i+c)&255).toString(16).padStart(2,"0")).join("")
  }
  for (let j=0;j<48;j++) {
    const input_hex=data([0,1,4,127,255,256][j%6],73,17*j)
    const output_hex=data([0,1,3,4,127,128,255,256][Math.floor(j/6)],131,5*j)
    rows.push({input_hex,output_hex,mask:(0xdeadbeef+j*631)>>>0,seed:(0xffffffff-j)>>>0})
  }
  return rows
}

function history(lab,digest,prior) {
  const output=[], rows=vectors()
  for (const id of inventory) {
    const {operator:o,client:c}=lab()
    const native=({desk:prior.linux,studio:prior.macos})[id]
    const pairs=[]
    let grant
    for (const [j,data] of rows.entries()) {
      const source=native && j<2 ? ["phoneA","tablet"][j]:id
      let slot
      if (source!==id) {
        const first=o.allow(source)
        o.lose(source)
        const rejection=c.begin(invoke(first,j+1,1,data))
        need(rejection.phase==="unavailable" && rejection.model_calls===0,"definite refusal")
        grant=o.allow(id,LIMITS,source)
        slot=c.begin({...invoke(grant,j+1,1,data),fallback_of:rejection.event})
        need(slot.requested_selection===first.selection && slot.fallback_of===rejection.event,"retry binding")
      } else {
        if (!grant || j%4===0 || (native && j===2)) grant=o.allow(id)
        const ordinal=(native && j<4)?j-1:j%4+1
        slot=c.begin(invoke(grant,j+1,ordinal,data))
      }
      provenance(slot)
      need(noPayload(slot) && slot.phase==="pending","dispatch")
      const answer=c.finish(slot.id,slot.event)
      provenance(answer)
      need(answer.requested_node===source && answer.assigned_node===id && answer.phase==="confirmed" &&
           answer.model_calls===1 && answer.status_word===0 && noPayload(c.status(slot.id)),"result")
      pairs.push([answer.frame_sha256,answer.result_sha256])
    }
    const ordered=digest(JSON.stringify(pairs))
    if (native) need(same(c.describe(id).profile,native.host_profile),"prior profile")
    for (const ref of Object.values(prior))
      need(ref.ordered_io_sha256===ordered && ref.native_calls===pairs.length,"historical I/O")
    output.push({id,target:c.describe(id).profile.target,model_calls:pairs.length,
      explicit_fallbacks:native?2:0,ordered_io_sha256:ordered})
  }
  return output
}

function scenarios(lab) {
  const rejects={}, samples={}
  const refuse=(label,expected,fn)=>{
    try { fn() }
    catch (error) {
      need(error.message===expected,label+" "+error.message)
      rejects[label]=expected
      return
    }
    throw new Error("expected rejection "+label)
  }
  {
    const {operator:o,client:c}=lab()
    need(inventory.every(n=>!c.describe(n).approved),"default closed")
    const a=o.allow("phoneA"), b=o.allow("phoneB"), linux=o.allow("edge")
    need(same(a.profile,b.profile) && a.profile.object_sha256===linux.profile.object_sha256,"alias setup")
    refuse("same_target_other_node","not_approved",()=>c.begin({...invoke(a),node:"phoneB"}))
    refuse("same_elf_wrong_target","profile",()=>c.begin({...invoke(a),profile:linux.profile}))
    for (const key of Object.keys(a.profile))
      refuse(key,"profile",()=>c.begin({...invoke(a),profile:{...a.profile,[key]:"other"}}))
    refuse("unregistered_version","no_common_version",()=>c.begin({...invoke(a),versions:[future]}))
    refuse("empty_versions","versions",()=>c.begin({...invoke(a),versions:[]}))
    refuse("duplicate_versions","versions",()=>c.begin({...invoke(a),versions:[VERSION,VERSION]}))
    refuse("extra_approval","arguments",()=>c.begin({...invoke(a),allow:true}))
    refuse("extra_source","arguments",()=>c.begin(invoke(a,1,1,{...example,source:"none"})))
    refuse("long_request","buffer",()=>c.begin(invoke(a,1,1,{...example,input_hex:"ff".repeat(257)})))
    refuse("bad_hex","buffer",()=>c.begin(invoke(a,1,1,{...example,output_hex:"0"})))
    refuse("mask","u32",()=>c.begin(invoke(a,1,1,{...example,mask:true})))
    refuse("skipped_ordinal","ordinal",()=>c.begin(invoke(a,1,2)))
    for (const key of Object.keys(LIMITS))
      refuse("cap_"+key,"limits",()=>o.allow("edge",{...LIMITS,[key]:LIMITS[key]+1}))
    const r=c.begin({...invoke(a),versions:[future,VERSION]})
    need(r.version===VERSION,"only supported common revision")
    samples.selected=c.finish(r.id,r.event)
    refuse("late_duplicate","no_pending_result",()=>c.finish(r.id,r.event))
    refuse("request_reuse","duplicate_request",()=>c.begin(invoke(b)))
    o.versionFixture("phoneB",[future])
    refuse("changed_revision","stale_epoch",()=>c.begin(invoke(b,2)))
    const b2=o.allow("phoneB")
    refuse("only_future_node","no_common_version",()=>c.begin({...invoke(b2,2),versions:[future,VERSION]}))
    o.versionFixture("phoneB",[future,VERSION])
    const b3=o.allow("phoneB",{...LIMITS,calls:1})
    const w=c.begin(invoke(b3,2))
    refuse("one_call_cap","quota",()=>c.begin(invoke(b3,3,2)))
    o.revoke("phoneB")
    need(c.status(2).phase==="unconfirmed" && noPayload(c.status(2)),"withdraw")
    refuse("revoked_reply","no_pending_result",()=>c.finish(w.id,w.event))
  }
  {
    const {operator:o,client:c}=lab()
    const a=o.allow("phoneA",{...LIMITS,ttl_seconds:2}), h=o.allow("desk",LIMITS,"phoneA")
    const mac=o.allow("studio",LIMITS,"tablet")
    o.lose(a.node)
    const missing=c.begin(invoke(a))
    need(missing.reason==="offline_before_dispatch" && missing.model_calls===0,"preflight")
    refuse("no_implicit_fallback","explicit_fallback_required",()=>c.begin(invoke(h,2)))
    refuse("wrong_refusal","fallback_reference",()=>c.begin({...invoke(h),fallback_of:0}))
    refuse("wrong_alternate","fallback_policy",()=>c.begin({...invoke(mac),fallback_of:missing.event}))
    refuse("changed_data","fallback_binding",()=>c.begin({...invoke(h,1,1,retryData),fallback_of:missing.event}))
    const slot=c.begin({...invoke(h),fallback_of:missing.event})
    need(slot.deadline===2 && slot.assigned_node==="desk" && slot.requested_node==="phoneA" &&
         slot.requested_selection===a.selection && slot.selection===h.selection,"fallback identity")
    refuse("obsolete_completion","no_pending_result",()=>c.finish(slot.id,missing.event))
    refuse("fallback_twice","fallback_reference",()=>c.begin({...invoke(h,1,2),fallback_of:missing.event}))
    samples.fallback=c.finish(slot.id,slot.event)
    need(samples.fallback.value===249 && samples.fallback.output_hex==="7d7dc0","result")
    const second=c.begin(invoke(a,2))
    const alternate=c.begin({...invoke(h,2,2),fallback_of:second.event})
    o.tick(2)
    refuse("minimum_deadline","no_pending_result",()=>c.finish(2,alternate.event))
    need(c.status(2).reason==="expired_after_dispatch","deadline attribution")
  }
  {
    const {operator:o,client:c}=lab()
    const a=o.allow("tablet"), h=o.allow("studio",LIMITS,"tablet")
    const slot=c.begin(invoke(a))
    o.lose(a.node)
    samples.lost=c.status(slot.id)
    need(samples.lost.phase==="unconfirmed" && samples.lost.model_calls===1,"ambiguous handoff")
    refuse("no_duplicate_work","fallback_reference",()=>c.begin({...invoke(h),fallback_of:slot.event}))
    refuse("no_offline_approval","offline_grant",()=>o.allow(a.node))
    o.restore(a.node)
    need(!c.describe(a.node).approved,"restored default")
    refuse("old_selection","stale_epoch",()=>c.begin(invoke(a,2)))
    const fresh=o.allow(a.node)
    refuse("replay_after_reconnect","duplicate_request",()=>c.begin(invoke(fresh)))
    const again=c.begin(invoke(fresh,2))
    samples.fresh=c.finish(2,again.event)
    const last=c.begin(invoke(fresh,3,2))
    o.restart()
    refuse("stale_completion","no_pending_result",()=>c.finish(3,last.event))
    need(c.status(3).phase==="unconfirmed" && c.status(3).reason==="restarted","restart outcome")
    refuse("lost_grant","stale_epoch",()=>c.begin(invoke(fresh,4,3)))
    refuse("retained_id","duplicate_request",()=>c.begin(invoke(o.allow(a.node),3)))
  }
  for (const item of Object.values(samples)) provenance(item)
  return {rejects,samples}
}

// Independent transition table for one fixed ID. Enumerate every length-four
// word over the events below, from both sides of the handoff boundary.
function interleavings(lab,digest) {
  const actions=["publish","fallback","phone_down","phone_back","host_down",
    "revoke_phone","revoke_host","expire","restart"]
  const counts={}, errors={}
  let sequences=0, decisions=0, checks=0
  const run=(online,word)=>{
    const {operator:o,client:c}=lab()
    const first=o.allow("phoneA"), host=o.allow("desk",LIMITS,"phoneA")
    if (!online) o.lose("phoneA")
    const start=c.begin(invoke(first))
    let phase=online?"pending":"unavailable", path="phoneA"
    let reason=online?null:"offline_before_dispatch"
    let phone=online, desk=true, approved=true
    const expected=()=>{
      const r=c.status(1)
      provenance(r)
      need(noPayload(r) && r.phase===phase && r.reason===reason && r.assigned_node===path &&
           r.requested_node==="phoneA" && r.requested_selection===first.selection &&
           r.model_calls===Number(online || path==="desk") &&
           r.fallback_of===(path==="desk"?start.event:null),"state after "+word.join(","))
      checks++
    }
    function retire(cause) {
      if (phase==="pending" || phase==="unavailable") {
        phase=phase==="pending"?"unconfirmed":"closed"
        reason=cause
      }
    }
    expected()
    for (const action of word) {
      let allowed=true, result, denied=false
      const before=c.status(1)
      if (action==="publish") allowed=phase==="pending"
      if (action==="fallback") allowed=phase==="unavailable" && approved && desk
      if (action==="phone_back") allowed=!phone
      try {
        switch (action) {
          case "publish": result=c.finish(1,before.event); break
          case "fallback": result=c.begin({...invoke(host),fallback_of:start.event}); break
          case "phone_down": o.lose("phoneA"); break
          case "phone_back": o.restore("phoneA"); break
          case "host_down": o.lose("desk"); break
          case "revoke_phone": o.revoke("phoneA"); break
          case "revoke_host": o.revoke("desk"); break
          case "expire": o.tick(30); break
          case "restart": o.restart(); break
          default: throw new Error("event")
        }
      } catch (e) {
        denied=true
        need(["no_pending_result","fallback_reference","fallback_policy","already_online",
              "not_approved","stale_epoch","expired","ordinal"].includes(e.message),e.message)
        errors[e.message]=(errors[e.message]||0)+1
      }
      need(allowed===!denied,"unexpected decision "+action+" "+word.join(","))
      decisions++
      if (result) {
        provenance(result)
        if (action==="publish") need(result.value===249 && result.output_hex==="7d7dc0","publication")
        else need(noPayload(result),"premature output")
      }
      if (allowed) switch (action) {
        case "publish": phase="confirmed"; break
        case "fallback": phase="pending"; path="desk"; reason=null; break
        case "phone_down":
          if (phone) retire("disconnected_after_dispatch")
          phone=false; break
        case "phone_back": phone=true; retire("node_recovered"); break
        case "host_down":
          if (path==="desk") retire("disconnected_after_dispatch")
          desk=false; break
        case "revoke_phone": retire("revoked"); break
        case "revoke_host":
          approved=false
          if (path==="desk") retire("revoked")
          break
        case "expire": retire(phase==="pending"?"expired_after_dispatch":"fallback_expired"); break
        case "restart": retire("restarted"); break
      }
      expected()
    }
    const bucket=[online?"dispatched":"offline",path,phase,reason||"ok"].join("/")
    counts[bucket]=(counts[bucket]||0)+1
    sequences++
  }
  function visit(word) {
    if (word.length===4) {
      run(false,word)
      run(true,word)
    } else for (const event of actions) visit([...word,event])
  }
  visit([])
  need(sequences===2*9**4 && decisions===4*sequences && checks===5*sequences,"matrix")
  return {actions,depth:4,sequences,decisions,checks,counts,errors,
    aggregate_sha256:digest(JSON.stringify([counts,errors]))}
}

function verify(data,digest,prior) {
  const lab=()=>laboratory(data,digest)
  const references=history(lab,digest,prior)
  const {rejects,samples}=scenarios(lab)
  const schedules=interleavings(lab,digest)
  return {schema:"hia.mix.multinode.offline-model.v1",network:false,connected_devices:0,
    native_executions:0,mobile_executions:0,wire_versions:[VERSION],limits:LIMITS,
    package:data.info,references,rejections:Object.keys(rejects).length,
    rejects,samples,schedules}
}

export {verify}
