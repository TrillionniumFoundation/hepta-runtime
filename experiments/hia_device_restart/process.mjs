// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {spawn,spawnSync} from "node:child_process"
import {mkdirSync,mkdtempSync,readFileSync,rmSync,writeFileSync} from "node:fs"
import {tmpdir} from "node:os"
import {join} from "node:path"
import {fileURLToPath} from "node:url"
import {DatabaseSync} from "node:sqlite"
import {create} from "./sqlite.mjs"
import {scenario,boundaries,response,need} from "./scenarios.mjs"

const worker=fileURLToPath(new URL("./worker.mjs",import.meta.url))
const args=(mode,point)=>["--no-warnings",worker,mode,point]
const options=dir=>({cwd:dir,stdio:["ignore","pipe","pipe"],timeout:45000,
  env:{LC_ALL:"C",HOME:dir,TMPDIR:dir}})
function fixture(work,name) {
  const dir=join(work,name)
  mkdirSync(dir,{mode:0o700})
  create(dir)
  return dir
}

function sqlInfo(dir) {
  const db=new DatabaseSync(join(dir,"queue.sqlite"))
  try {
    need(Object.values(db.prepare("PRAGMA quick_check").get())[0]==="ok","database integrity")
    const row=db.prepare("SELECT phase FROM request WHERE id=1").get()
    const version=db.prepare("SELECT sqlite_version() AS v").get().v
    return {phase:row?.phase||"empty",version}
  } finally { db.close() }
}

function driver(dir,counters) {
  function call(mode,point="normal") {
    counters.workers++
    const result=spawnSync(process.execPath,args(mode,point),{
      ...options(dir),encoding:"utf8",maxBuffer:65536})
    if (result.error) throw result.error
    need(!result.stderr,result.stderr||"child stderr")
    if (point!=="normal") {
      need(result.signal==="SIGKILL" && result.status===null &&
           result.stdout==="cut "+point+"\n","missing exit at "+point)
      counters.kills++
      return
    }
    need(result.signal===null && result.status===0,"unexpected exit "+mode)
    return JSON.parse(result.stdout)
  }
  return {
    stop:point=>call("invoke",point),run:mode=>call(mode),conflicts:()=>call("mismatch"),
    events:()=>readFileSync(join(dir,"events"),"utf8")
  }
}

async function race(dir,counters) {
  const count=4
  let waiting=0
  function contender() {
    counters.workers++
    return new Promise((resolve,reject)=>{
      const p=spawn(process.execPath,args("invoke","race"),options(dir))
      let stdout="", stderr="", announced=false
      p.once("error",reject)
      p.stderr.on("data",chunk=>{stderr+=chunk})
      p.stdout.on("data",chunk=>{
        stdout+=chunk
        if (!announced && stdout.startsWith("prepared\n")) {
          announced=true
          if (++waiting===count) {
            try { writeFileSync(join(dir,"release"),"go\n",{flag:"wx",mode:0o600}) }
            catch (e) { reject(e) }
          }
        }
      })
      p.once("close",(code,signal)=>{
        try {
          need(announced && !stderr && code===0 && signal===null,stderr||"contender")
          resolve(JSON.parse(stdout.slice("prepared\n".length)))
        } catch (e) { reject(e) }
      })
    })
  }
  const jobs=await Promise.allSettled(Array.from({length:count},contender))
  const responses=jobs.map(job=>{
    if (job.status==="rejected") throw job.reason
    return job.value
  })
  const fresh=responses.filter(row=>row.source==="fresh_model").length
  need(waiting===count && fresh===1,"exclusive claim")
  for (const row of responses) {
    if (row.phase==="unconfirmed") response(row,"unconfirmed")
    else {
      need(row.source==="journal" || row.source==="fresh_model","race result")
      response(row,"confirmed",row.source)
    }
  }
  const probe=driver(dir,counters)
  response(probe.run("invoke"),"confirmed","journal")
  need(probe.events()==="DM" && sqlInfo(dir).phase==="confirmed","race witness")
  return {contenders:count,owners:fresh,witness:probe.events(),last_reply:"journal"}
}

async function processTest(data,model) {
  need(process.platform==="linux","Linux required for this process test")
  process.umask(0o077)
  const work=mkdtempSync(join(tmpdir(),"hia-device-restart-"))
  const counters={workers:0,kills:0}
  try {
    writeFileSync(join(work,"mix.core"),data.core,{flag:"wx",mode:0o600})
    const rows=[]
    let version
    for (const spec of boundaries) {
      const dir=fixture(work,spec[0])
      const event=scenario(driver(dir,counters),spec)
      const info=sqlInfo(dir)
      version=info.version
      need(info.phase===(event.initial==="unconfirmed"?"claimed":"confirmed"),"stored state")
      rows.push(event)
    }
    need(JSON.stringify(rows)===JSON.stringify(model.rows),"restart table differs")
    const competition=await race(fixture(work,"race"),counters)
    need(counters.kills===10 && counters.workers===75,"process coverage")
    return {schema:"hia.mix.restart.sqlite.v1",node:process.versions.node,sqlite:version,
      os:process.platform,architecture:process.arch,storage:"SQLite DELETE + EXTRA",
      ...counters,physical_power_loss_tested:false,network:false,native_application_calls:0,
      real_device_calls:0,competition,mismatch_checks:model.mismatch_checks,rows}
  } finally {
    rmSync(work,{recursive:true,force:true})
  }
}

export {processTest}
