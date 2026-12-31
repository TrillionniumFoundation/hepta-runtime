// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {execFileSync} from "node:child_process"
import {mkdtempSync,readFileSync,rmSync,writeFileSync} from "node:fs"
import {tmpdir} from "node:os"
import {isAbsolute,join} from "node:path"
import assert from "node:assert/strict"
import {inspectImage} from "./elf.mjs"

const revision="28.2.13676358", api=35

async function exercise(groups,caller,mode,digest) {
  assert.equal(process.platform,"linux")
  assert.equal(process.arch,"x64")
  assert.ok(mode==="link" || mode==="simulate")
  const sdk=process.env.ANDROID_HOME
  assert.ok(sdk && isAbsolute(sdk),"trusted SDK directory ANDROID_HOME")
  const ndk=join(sdk,"ndk",revision)
  const bin=join(ndk,"toolchains/llvm/prebuilt/linux-x86_64/bin")
  const props=readFileSync(join(ndk,"source.properties"),"utf8")
  assert.equal(/^Pkg.Revision\s*=\s*(\S+)/m.exec(props)?.[1],revision)
  const scratch=mkdtempSync(join(tmpdir(),"hia-ndk-"))
  const tool=(name,args)=>execFileSync(join(bin,name),args,{
    cwd:scratch,encoding:"utf8",timeout:120000,maxBuffer:4*1024*1024,
    stdio:["ignore","pipe","inherit"]
  })
  const put=(name,bytes)=>{
    const file=join(scratch,name)
    writeFileSync(file,bytes,{flag:"wx",mode:0o600})
    return file
  }
  try {
    const metadata={schema:"hia.android.abi.v1",ndk:revision,api,
      compiler:tool("clang++",["--version"]).split("\n")[0],physical_device:false}
    const source=put("probe.cpp",caller)
    const header=put("guard.h",`#include <sys/cdefs.h>
#include <android/api-level.h>
#if !defined(__BIONIC__) || !defined(__ANDROID__) || __ANDROID_API__ != 35
#error Android Bionic API 35 required
#endif
static_assert(sizeof(void*)==8 && sizeof(unsigned)==4);
`)
    const linked=[]
    for (const group of groups) {
      const {id,objects,machine}=group
      assert.equal(objects.length,5)
      const inputs=objects.map(item=>put(id+"-"+item.symbol+".o",item.bytes))
      const path=join(scratch,id)
      tool(group.ndk+api+"-clang++",["-std=c++17","-O2","-fno-exceptions","-fno-rtti",
        "-nostdlib++","-fPIE","-pie","-include",header,source,...inputs,
        "-Wl,-z,noexecstack,-z,relro,-z,now,--no-undefined",
        "-Wl,-z,max-page-size=16384,-z,common-page-size=16384","-o",path])
      const bytes=readFileSync(path)
      const detail=inspectImage(bytes,machine,objects,api)
      const headers=tool("llvm-readelf",["-W","-h","-l","-d","-n",path])
      assert.match(headers,/\/system\/bin\/linker64/)
      assert.match(headers,/Shared library: \[libc\.so\]/)
      assert.match(headers,/\.note\.android\.ident/)
      linked.push({id,hia_target:group.target,link_target:group.ndk+api,...detail,
        bytes:bytes.length,sha256:digest(bytes)})
      console.error("HIA-NDK",id,group.ndk+api,digest(bytes),detail.matched_bodies)
    }
    const report={...metadata,linked,arm64_execution:false,emulator:null}
    if (mode==="simulate") {
      const {simulate}=await import("./emulator.mjs")
      const x64=linked.find(x=>x.id==="x64-sysv")
      report.emulator=await simulate(sdk,scratch,join(scratch,x64.id),x64.sha256,digest)
    }
    return report
  } finally {
    rmSync(scratch,{recursive:true,force:true})
  }
}

export {exercise}
