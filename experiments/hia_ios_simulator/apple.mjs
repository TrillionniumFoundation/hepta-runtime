// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {execFileSync} from "node:child_process"
import {mkdtempSync,readFileSync,rmSync,writeFileSync} from "node:fs"
import {tmpdir,machine,release} from "node:os"
import {join} from "node:path"
import {randomUUID} from "node:crypto"
import assert from "node:assert/strict"
import {layout} from "./mach.mjs"

const guard=`#include <TargetConditionals.h>
#if !TARGET_OS_SIMULATOR || !TARGET_OS_IOS || !defined(__arm64__) || TARGET_OS_MACCATALYST
#error iOS Simulator arm64 only
#endif
static_assert(sizeof(void*)==8 && sizeof(unsigned)==4);
`

function choose(runtimes,types) {
  const ios=runtimes.filter(r=>r.isAvailable===true &&
    /^com\.apple\.CoreSimulator\.SimRuntime\.iOS-\d+(?:-\d+)+$/.test(r.identifier) &&
    parseInt(r.version,10)>=16 && (!r.supportedArchitectures ||
    r.supportedArchitectures.includes("arm64")))
  ios.sort((a,b)=>b.version.localeCompare(a.version,"en",{numeric:true}))
  for (const r of ios) {
    const [major,minor=0,patch=0]=r.version.split(".").map(Number)
    const version=major*65536+minor*256+patch
    const supplied=r.supportedDeviceTypes?.map(t=>typeof t==="string"?t:t.identifier)
    const phones=types.filter(t=>
      /^com\.apple\.CoreSimulator\.SimDeviceType\.iPhone-[A-Za-z0-9-]+$/.test(t.identifier) &&
      (!supplied?.length || supplied.includes(t.identifier)) &&
      (!t.supportedArchitectures || t.supportedArchitectures.includes("arm64")) &&
      (t.minRuntimeVersion??0)<=version && (t.maxRuntimeVersion??0xffffffff)>=version)
    phones.sort((a,b)=>b.identifier.localeCompare(a.identifier,"en",{numeric:true}))
    if (phones.length) return {runtime:r.identifier,version:r.version,
      build:r.buildversion??null,type:phones[0].identifier}
  }
  throw Error("no installed compatible arm64 iOS Simulator runtime and iPhone type")
}

function exercise(files,caller,target,mode,digest) {
  assert.equal(process.platform,"darwin")
  assert.equal(machine(),"arm64")
  assert.equal(process.arch,"arm64")
  assert.equal(target,"arm64-apple-ios16.0-simulator")
  assert.ok(mode==="link" || mode==="simulate")
  const scratch=mkdtempSync(join(tmpdir(),"hia-ios-abi-"))
  const run=(program,args,timeout=120000)=>execFileSync(program,args,{
    cwd:scratch,timeout,maxBuffer:4*1024*1024,encoding:"utf8",
    stdio:["ignore","pipe","inherit"]
  }).trim()
  const xcrun=(...args)=>run("/usr/bin/xcrun",args)
  const sdk=(...args)=>xcrun("--sdk","iphonesimulator",...args)
  const sim=(...args)=>xcrun("simctl",...args)
  const put=(name,content)=>{
    const path=join(scratch,name)
    writeFileSync(path,content,{flag:"wx",mode:0o600})
    return path
  }
  try {
    const sysroot=sdk("--show-sdk-path")
    const metadata={schema:"hia.ios.simulator.abi.v1",target,host:release(),
      xcode:xcrun("xcodebuild","-version"),sdk:sdk("--show-sdk-version"),
      compiler:sdk("clang++","--version").split("\n")[0],mobile_device:false}
    const probe=put("probe.cpp",caller), header=put("guard.h",guard)
    const linked=[]
    for (const family of ["flow","typed"]) {
      const specs=files[family]
      assert.equal(specs.length,5)
      const objects=specs.map(({symbol,bytes})=>put(family+"-"+symbol+".o",bytes))
      const binary=join(scratch,family)
      sdk("clang++","-std=c++17","-O2","-target",target,"-isysroot",sysroot,
          "-include",header,probe,...objects,"-Wl,-export_dynamic","-Wl,-adhoc_codesign","-o",binary)
      run("/usr/bin/codesign",["--verify",binary])
      const bytes=readFileSync(binary)
      const mach=layout(bytes,2,7)
      for (const spec of specs) mach.locate(spec.symbol,spec.body)
      linked.push({family,executable:digest(bytes),bytes:bytes.length,
        build:mach.build,matched_bodies:specs.length})
      console.error("HIA-IOS-LINK",family,target,digest(bytes),specs.length)
    }
    if (mode==="link") return {...metadata,linked,simulator_execution:false,calls:0}
    // Query installed runtimes and templates only. Never enumerate, boot or
    // modify an existing simulator. Only the freshly returned UUID is used.
    const selected=choose(JSON.parse(sim("list","runtimes","--json")).runtimes,
      JSON.parse(sim("list","devicetypes","--json")).devicetypes)
    const uuid=sim("create","HIA-ABI-"+randomUUID(),selected.type,selected.runtime)
    assert.match(uuid,/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i)
    try {
      run("/usr/bin/xcrun",["simctl","bootstatus",uuid,"-b"],300000)
      for (const item of linked) {
        const binary=join(scratch,item.family)
        assert.equal(digest(readFileSync(binary)),item.executable)
        const stdout=sim("spawn",uuid,binary)
        assert.equal(stdout,"cases=65536 calls=327680 checksum=c6a18805")
        item.reply=stdout
        console.error("HIA-IOS-SIMULATOR",item.family,selected.runtime,stdout)
      }
    } finally {
      try { sim("shutdown",uuid) }
      finally { sim("delete",uuid) }
    }
    return {...metadata,selected,linked,simulator_execution:true,calls:655360,
      created_and_deleted:true}
  } finally {
    rmSync(scratch,{recursive:true,force:true})
  }
}
export {exercise}
