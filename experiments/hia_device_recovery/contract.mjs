// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// No transport. Nodes are local labels. The operator is a test fixture,
// not a pairing mechanism. Public counters correlate requests only.
import {request,method} from "./method.mjs"

const VERSION="hia.local.mix.v1"
const LIMITS=Object.freeze({input_bytes:256,output_bytes:256,ttl_seconds:30,calls:4})
const uint=(n,hi=0x7fffffff)=>Number.isInteger(n) && n>0 && n<=hi
const fields=(obj,names)=>obj!==null && typeof obj==="object" && !Array.isArray(obj) &&
  Object.keys(obj).length===names.length && names.every(k=>Object.hasOwn(obj,k))
const need=(ok,reason)=>{if(!ok) throw new Error(reason)}
const equal=(a,b)=>fields(a,Object.keys(b)) && Object.keys(b).every(k=>a[k]===b[k])
const scope=Object.freeze({origin:"offline_model",network:false,execution_target:null,
  native_execution:false,mobile_execution:false})
const layouts={desk:"host",studio:"macos",edge:"linux",phoneA:"android",phoneB:"android",tablet:"ios"}

function laboratory({core,profiles},digest) {
  const mix=method(core,digest)
  const nodes=new Map(Object.entries(layouts).map(([id,k])=>[id,{
    id,profile:profiles[k],epoch:1,online:true,grant:null,versions:[VERSION]
  }]))
  // Journal has only identities, deadlines and decisions. Data and unpublished
  // output are private to this volatile model and never restored after a restart.
  const journal=new Map(), pending=new Map()
  let clock=0, serial=0, nextID=1
  const node=id=>{need(nodes.has(id),"unknown_node");return nodes.get(id)}
  function number() {
    need(uint(serial+1),"counter")
    return ++serial
  }
  function ticket(row) {
    const n=node(row.assigned)
    return {...scope,id:row.id,phase:row.phase,event:row.event,requested_node:row.original,
      requested_target:node(row.original).profile.target,assigned_node:n.id,
      requested_epoch:row.requested_epoch,requested_selection:row.requested_selection,
      profile:n.profile,deadline:row.until,fallback_reason:row.fallback?"offline_before_dispatch":null,
      assigned_target:n.profile.target,version:row.version,epoch:row.epoch,selection:row.selection,
      frame_sha256:row.frame_sha256,ordinal:row.ordinal,fallback_of:row.fallback,
      reason:row.reason,model_calls:row.calls}
  }
  function stop(row,reason) {
    pending.delete(row.id)
    row.phase=row.phase==="pending"?"unconfirmed":"closed"
    row.reason=reason
  }
  function invalidate(n,reason) {
    for (const row of journal.values()) {
      if ((row.assigned===n.id || row.original===n.id) &&
          (row.phase==="pending" || row.phase==="unavailable")) stop(row,reason)
    }
  }
  function expire() {
    for (const row of journal.values())
      if ((row.phase==="pending" || row.phase==="unavailable") && clock>=row.until)
        stop(row,row.phase==="pending"?"expired_after_dispatch":"fallback_expired")
  }
  function drop(n,reason) {
    invalidate(n,reason)
    n.grant=null
    n.epoch++
  }

  // Operator-owned immutable deployment and approval choices. No invocation
  // argument can create an approval, select a new package or reset an epoch.
  const operator={
    allow(id,limits=LIMITS,from=null) {
      const n=node(id)
      need(n.online,"offline_grant")
      need(fields(limits,Object.keys(LIMITS)) &&
        Object.entries(LIMITS).every(([k,cap])=>uint(limits[k],cap)),"limits")
      if (from!==null) need(["desk","studio"].includes(id) && node(from)!==n,"fallback_policy")
      invalidate(n,"replaced")
      n.grant={selection:number(),epoch:n.epoch,until:clock+limits.ttl_seconds,
        next:1,limits:{...limits},from}
      return {node:id,epoch:n.epoch,selection:n.grant.selection,profile:{...n.profile},
        versions:[VERSION]}
    },
    revoke(id) {drop(node(id),"revoked")},
    lose(id) {
      const n=node(id)
      if (n.online) {
        n.online=false
        // An observed outage does not erase the local preflight policy.
        // Fresh observations after recovery always require a new approval.
        invalidate(n,"disconnected_after_dispatch")
      }
    },
    restore(id) {
      const n=node(id)
      need(!n.online,"already_online")
      drop(n,"node_recovered")
      n.online=true
    },
    versionFixture(id,versions) {
      need(Array.isArray(versions) && versions.length>0 && versions.every(v=>typeof v==="string"),"fixture")
      const n=node(id)
      drop(n,"version_changed")
      n.versions=versions.slice()
    },
    tick(seconds) {
      need(uint(seconds) && Number.isSafeInteger(clock+seconds),"clock")
      clock+=seconds
      expire()
    },
    restart() {
      // Model a process restart with a trusted, retained in-memory ledger.
      // Pending operations lose their result, unused fallbacks become closed.
      for (const n of nodes.values()) drop(n,"restarted")
      need(!pending.size,"unpublished data")
    }
  }

  function authorize(req) {
    const n=node(req.node), g=n.grant
    need(req.epoch===n.epoch,"stale_epoch")
    need(g && g.epoch===n.epoch && req.selection===g.selection,"not_approved")
    need(clock<g.until,"expired")
    need(Array.isArray(req.versions) && req.versions.length>0 && req.versions.length<=4 &&
      req.versions.every(v=>typeof v==="string" && v.length<=64) &&
      new Set(req.versions).size===req.versions.length,"versions")
    // Intersect only explicit versions with both the node and implemented set.
    const version=req.versions.find(v=>v===VERSION && n.versions.includes(v))
    need(version,"no_common_version")
    need(equal(req.profile,n.profile),"profile")
    need(g.next<=g.limits.calls,"quota")
    need(req.ordinal===g.next,"ordinal")
    return {n,g,version}
  }

  function begin(req) {
    const names=["id","node","epoch","selection","profile","versions","ordinal","data"]
    need(fields(req,names) || fields(req,[...names,"fallback_of"]),"arguments")
    const {n,g,version}=authorize(req)
    const frame=request(req.data,g.limits,digest)
    const fallback=Object.hasOwn(req,"fallback_of")
    const prior=journal.get(req.id)
    let original=n.id, until=g.until
    if (!fallback) {
      need(!prior,"duplicate_request")
      need(uint(req.id,128) && req.id===nextID,"sequence")
      need(g.from===null,"explicit_fallback_required")
    } else {
      // Only a definite pre-dispatch refusal qualifies. A lost reply is not
      // evidence that the first attempt did not execute.
      need(prior && prior.phase==="unavailable" && prior.event===req.fallback_of &&
           prior.calls===0 && prior.until>clock,"fallback_reference")
      const source=node(prior.original)
      need(g.from===source.id && n.online && !source.online,"fallback_policy")
      need(source.epoch===prior.epoch && source.grant?.selection===prior.selection,"stale_fallback")
      need(prior.frame_sha256===frame.frame_sha256 && version===prior.version,"fallback_binding")
      original=source.id
      until=Math.min(until,prior.until)
    }
    const row={id:req.id,assigned:n.id,original,epoch:n.epoch,selection:g.selection,version,
      event:number(),ordinal:g.next,frame_sha256:frame.frame_sha256,until,calls:0,
      requested_epoch:fallback?prior.epoch:n.epoch,requested_selection:fallback?prior.selection:g.selection,
      fallback:fallback?prior.event:null,phase:"unavailable",reason:"offline_before_dispatch"}
    if (!fallback) nextID++
    journal.set(req.id,row)
    if (n.online) {
      // Charge the attempt before any computation. Return no payload until
      // publication is explicitly confirmed in the same still-valid epoch.
      g.next++
      row.calls=1
      row.phase="pending"
      row.reason=null
      try { pending.set(req.id,mix(frame)) }
      catch (error) { stop(row,"model_failure"); throw error }
    }
    return ticket(row)
  }
  function finish(id,event) {
    const row=journal.get(id)
    need(row && row.event===event && row.phase==="pending","no_pending_result")
    const n=node(row.assigned)
    need(n.online && n.epoch===row.epoch && n.grant?.selection===row.selection &&
         clock<row.until && pending.has(id),"stale_completion")
    const result=pending.get(id)
    pending.delete(id)
    row.phase="confirmed"
    return {...ticket(row),...result}
  }
  function status(id) {
    const row=journal.get(id)
    need(row,"unknown_request")
    return ticket(row)
  }
  function describe(id) {
    const n=node(id)
    return {...scope,node:id,epoch:n.epoch,profile:{...n.profile},online:n.online,
      versions:n.versions.slice(),approved:!!n.grant && clock<n.grant.until}
  }
  return {operator,client:{describe,begin,finish,status}}
}

export {laboratory,LIMITS,VERSION}
