// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {recover,modes} from "./protocol.mjs"

const boundaries=[
  ["before_prepare","absent",""],
  ["prepare_open","absent",""],
  ["prepared","ready",""],
  ["claim_open","ready",""],
  ["claimed","unconfirmed",""],
  ["after_marker","unconfirmed","D"],
  ["after_model","unconfirmed","DM"],
  ["after_result","unconfirmed","DM"],
  ["confirm_open","unconfirmed","DM"],
  ["confirmed","confirmed","DM"]
]
const conflicts=modes.filter(m=>!["invoke","review","disabled"].includes(m))
const need=(ok,why)=>{if(!ok)throw new Error(why)}

function response(record,phase,source) {
  need(record.phase===phase && record.id===1 && record.origin==="offline_model" &&
       !record.network && !record.mobile_execution && !record.native_execution &&
       record.execution_target===null,"outcome "+phase)
  if (source) {
    need(record.source===source && record.value===249 && record.output_hex==="7d7dc0" &&
      record.result_sha256==="97d7ea05fda7663e41e3097761e80b2044e12fb553cc0c49816b15a6c9acbc83",
      "result "+source)
  } else need(!("value" in record || "output_hex" in record || "result_sha256" in record ||
                "source" in record),"unpublished data")
}

// Every call to the worker driver is a new process in the SQLite suite.
// In the JS baseline the same table is checked against copy-on-commit state.
function scenario(driver,[cut,phase,witness]) {
  driver.stop(cut)
  need(driver.events()===witness,"before recovery "+cut)
  response(driver.run("review"),phase)
  response(driver.run("disabled"),"operator_disabled")
  const mismatch=driver.conflicts()
  need(mismatch.length===conflicts.length,"conflict coverage")
  for (const row of mismatch)
    response(row,phase==="absent"?"outside_fixture":"identity_conflict")
  need(driver.events()===witness,"read-only recovery")
  const first=driver.run("invoke")
  const pending=phase==="unconfirmed"
  response(first,pending?"unconfirmed":"confirmed",
    pending?undefined:phase==="confirmed"?"journal":"fresh_model")
  response(driver.run("review"),pending?"unconfirmed":"confirmed")
  const again=driver.run("invoke")
  response(again,pending?"unconfirmed":"confirmed",pending?undefined:"journal")
  const end=driver.events()
  need(end===(pending?witness:"DM"),"duplicate or missing attempt "+cut)
  return {cut,initial:phase,witness,authorized_recovery:first.source||first.phase,
    repeated:again.source||again.phase,final_witness:end}
}

function memory(data,digest) {
  let record=null, events=""
  const rollback={}
  function process(mode,cut=null,interleave=()=>{}) {
    const store={
      tx(fn) {
        let next=record
        const result=fn({
          get:id=>{need(id===1,"key");return next},
          insert(id,binding) {
            need(id===1 && !next,"first insert")
            next={phase:"ready",answer:null,binding}
          },
          advance(id,binding,phase,after,answer) {
            need(id===1 && next?.binding===binding && next.phase===phase,"transition")
            next={phase:after,answer,binding}
          }
        })
        record=next
        return result
      }
    }
    const checkpoint=tag=>{
      interleave(tag)
      if (tag===cut) throw rollback
    }
    return recover(store,data,digest,mode,checkpoint,marker=>events+=marker)
  }
  function stop(cut,interleave) {
    try { process("invoke",cut,interleave) }
    catch (e) {if (e===rollback) return;throw e}
    throw new Error("missing checkpoint "+cut)
  }
  return {stop,process,events:()=>events}
}

// Simulated process interleavings at transaction boundaries only. Never
// nest a writer while the first process holds SQLite's write lock.
function interleavings(data,digest) {
  const unlocked=["prepared","claimed","after_marker","after_model","after_result","confirmed"]
  let completed=0
  for (const point of unlocked) {
    for (const crash of [false,true]) {
      const worker=memory(data,digest)
      let other
      const enter=tag=>{
        if (tag===point) other=worker.process("invoke")
      }
      const early=point==="prepared", late=point==="confirmed"
      if (crash) worker.stop(point,enter)
      else response(worker.process("invoke",null,enter),"confirmed",early?"journal":"fresh_model")
      if (early || late) response(other,"confirmed",early?"fresh_model":"journal")
      else response(other,"unconfirmed")
      const pending=crash && !(early || late)
      response(worker.process("invoke"),pending?"unconfirmed":"confirmed",pending?undefined:"journal")
      const witness=pending?boundaries.find(([cut])=>cut===point)[2]:"DM"
      need(worker.events()===witness,"interleaved recovery "+point)
      completed++
    }
  }
  // Let the other process fail at each checkpoint while the first is
  // paused after prepare. The first must re-read the row before dispatch.
  for (const [cut,phase,witness] of boundaries) {
    const worker=memory(data,digest)
    const result=worker.process("invoke",null,tag=>{
      if (tag==="prepared") worker.stop(cut)
    })
    const pending=phase==="unconfirmed"
    response(result,pending?"unconfirmed":"confirmed",
      pending?undefined:phase==="confirmed"?"journal":"fresh_model")
    response(worker.process("invoke"),pending?"unconfirmed":"confirmed",pending?undefined:"journal")
    need(worker.events()===(pending?witness:"DM"),"competing crash "+cut)
    completed++
  }
  return {transactions:"serial writers, simulated",points:unlocked,schedules:completed}
}

function baseline(data,digest) {
  const rows=boundaries.map(spec=>{
    const {stop,process,events}=memory(data,digest)
    const driver={
      stop,
      run:mode=>process(mode),events,conflicts:()=>conflicts.map(k=>process(k))
    }
    return scenario(driver,spec)
  })
  return {schema:"hia.mix.restart.model.v1",storage:"in_memory",child_processes:0,
    network:false,scope:"fixed offline model only",conflicts,
    mismatch_checks:rows.length*conflicts.length,interleavings:interleavings(data,digest),rows}
}

export {baseline,boundaries,conflicts,scenario,response,need}
