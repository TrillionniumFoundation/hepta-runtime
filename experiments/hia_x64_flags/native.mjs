// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {spawnSync,execFileSync} from "node:child_process"
import {chmodSync,mkdtempSync,readFileSync,rmSync,writeFileSync} from "node:fs"
import {tmpdir} from "node:os"
import {join,resolve} from "node:path"
import {linux,windows} from "../hia_call_targets/x86.mjs"

function need(ok,msg) { if (!ok) throw Error(msg) }

function emitter(dir,builder,tools,source,frames,digest) {
  need(process.arch==="arm64" && process.platform==="linux","Linux ARM64 only")
  const env={PATH:"/usr/bin:/bin",LC_ALL:"C"}
  function install(name,data,stamp) {
    const path=join(dir,name)
    need(digest(data)===stamp,"command "+name)
    writeFileSync(path,data,{flag:"wx",mode:0o500})
    chmodSync(path,0o500)
    return (input,status)=>{
      need(digest(readFileSync(path))===stamp,"command on disk")
      const r=spawnSync("/usr/bin/prlimit",["--cpu=20","--as=2147483648","--stack=16777216",
        "--core=0","--fsize=0","--",path],{input,cwd:dir,env,timeout:30000,maxBuffer:1048576,
                                         killSignal:"SIGKILL"})
      need(!r.error && !r.signal && r.status===status && !r.stderr.length,
           name+" status "+r.status+" "+(r.error?.code||r.signal||""))
      return r.stdout
    }
  }
  const build=install("builder",readFileSync(resolve(builder)),tools.builder)
  const image=build(Buffer.from(source),0)
  const run=install("emit",image,tools.command.sha256)
  let rejected=0
  for (const f of frames) {
    const bytes=run(f.input,f.rejected?75:0)
    need(bytes.equals(f.bytes),"native reply "+f.name+" "+f.target)
    if (f.rejected) rejected++
  }
  return {platform:"linux-arm64",command:digest(image),bytes:image.length,
          accepted:frames.length-rejected,rejected,executedObjects:0}
}

function probe(dir,mode,tools,cpp,{report,frames},digest) {
  const win=mode==="win32-x64",target=win?windows:linux
  need((win || mode==="linux-x64") && process.platform+"-"+process.arch===mode,"native x64 only")
  const cases=frames.filter(f=>f.target===target && f.fixed)
  need(cases.length===5 && new Set(cases.map(f=>f.name)).size===5,"probe set")
  const put=(name,data)=>writeFileSync(join(dir,name),data,{flag:"wx",mode:0o600})
  const data=cases.map((f,i)=>{
    const item=report.records.find(x=>x.target===target && x.name===f.name)
    const file=i+(win?".obj":".o")
    need(item && digest(f.bytes)===item.object,"case")
    put(file,f.bytes)
    need(digest(readFileSync(join(dir,file)))===item.object,"object on disk")
    return {name:f.name,file,object:item.object}
  })
  put("probe.cpp",cpp)
  const names=data.map(row=>row.file)
  const opts={cwd:dir,timeout:60000,maxBuffer:1048576,windowsHide:true}
  if (win)
    execFileSync("cl.exe",["/nologo","/O2","/std:c++17","/EHsc","probe.cpp",...names,"/Fe:run.exe"],opts)
  else
    execFileSync("/usr/bin/c++",["-O2","-std=c++17","probe.cpp",...names,"-Wl,-z,noexecstack","-o","run"],opts)
  const out=execFileSync(join(dir,win?"run.exe":"run"),[],opts).toString("ascii").replaceAll("\r\n","\n")
  need(out===tools.referenceDigests.join("\n")+"\n","probe output")
  return {platform:mode,target,data,iterations:131072,calls:131072*5,digests:tools.referenceDigests}
}

function run(mode,builder,tools,cpp,state,source,digest) {
  const dir=mkdtempSync(join(resolve(tmpdir()),"hia-x64-flags-"))
  try {
    if (process.platform!=="win32") chmodSync(dir,0o700)
    if (mode==="arm64-emitter")
      return emitter(dir,builder,tools,source,state.frames,digest)
    return probe(dir,mode,tools,cpp,state,digest)
  } finally {
    rmSync(dir,{recursive:true,force:true,maxRetries:3})
  }
}
export {run}
