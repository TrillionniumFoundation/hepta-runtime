// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {execFileSync,spawnSync} from "node:child_process"
import {mkdtempSync,readFileSync,rmSync,writeFileSync} from "node:fs"
import {tmpdir,machine,release} from "node:os"
import {join} from "node:path"
import assert from "node:assert/strict"
import {inspect} from "./inspect.mjs"
import {digest,local} from "./emit.mjs"

const table=[
  ["macosx","MacOSX",1,"arm64-apple-macos13","TARGET_OS_OSX && !TARGET_OS_SIMULATOR"],
  ["iphoneos","iPhoneOS",2,"arm64-apple-ios16.0","TARGET_OS_IOS && !TARGET_OS_SIMULATOR"],
  ["iphonesimulator","iPhoneSimulator",7,"arm64-apple-ios16.0-simulator","TARGET_OS_IOS && TARGET_OS_SIMULATOR"]
]

function exercise(groups,mode) {
  assert.equal(process.platform,"darwin")
  assert.equal(process.arch,"arm64")
  assert.equal(machine(),"arm64")
  const scratch=mkdtempSync(join(tmpdir(),"hia-apple-"))
  try {
    const child={cwd:scratch,encoding:"utf8",timeout:120000,maxBuffer:1048576,
      env:{PATH:"/usr/bin:/bin",TMPDIR:scratch,LC_ALL:"C"}}
    const run=(file,args)=>execFileSync(file,args,{...child,stdio:["ignore","pipe","inherit"]}).trim()
    const put=(file,contents)=>writeFileSync(join(scratch,file),contents,{flag:"wx",mode:0o600})
    const dev=run("/usr/bin/xcode-select",["-p"])
    const clang=join(dev,"Toolchains/XcodeDefault.xctoolchain/usr/bin/clang++")
    const compiler=run(clang,["--version"]).split("\n")[0]
    const caller=local("../hia_platform_probe/probe.cpp")
    assert.equal(digest(caller),"5e39b301c544f39f8a44389e808aaf99bdd226c5d6ab0bf7b052329a78268c91")
    const linked=[],rejectedLinks=[]
    let rejected=0
    for (const [sdk,name,platform,target,condition] of table) {
      const sysroot=join(dev,"Platforms",name+".platform","Developer/SDKs",name+".sdk")
      const version=JSON.parse(readFileSync(join(sysroot,"SDKSettings.json"),"utf8")).Version
      const expected=version.split(".").reduce((n,s,i)=>n+Number(s)*256**(2-i),0)
      const specs=groups[sdk]
      assert.equal(specs.length,5)
      const files=specs.map(item=>{
        const {bytes,symbol}=item
        inspect(bytes,1,platform,[item])
        for (const [,,other] of table) if (other!==platform) {
          assert.throws(()=>inspect(bytes,1,other,[item]))
          rejected++
        }
        const file=sdk+"-"+symbol+".o"
        put(file,bytes)
        return file
      })
      const guard=`#include <TargetConditionals.h>
#if !defined(__arm64__) || TARGET_OS_MACCATALYST || !(${condition})
#error wrong target
#endif
static_assert(sizeof(void*)==8 && sizeof(unsigned)==4);
`
      put(sdk+".cpp",guard+specs.map(x=>x.header).join("")+caller)
      const command=["-target",target,"-isysroot",sysroot,"-std=c++17","-O2",sdk+".cpp"]
      run(clang,[...command,...files,"-Wl,-export_dynamic","-o",sdk])
      // One known leaf from a different Apple platform, four matching ones.
      // No failed or mixed build is ever selected for execution.
      for (const [other] of table) if (other!==sdk) {
        const wrong="foreign-"+sdk+"-"+other+".o"
        put(wrong,groups[other][0].bytes)
        const fail=spawnSync(clang,[...command,wrong,...files.slice(1),
          "-Wl,-export_dynamic","-o","wrong-"+sdk+"-"+other],child)
        if (fail.error) throw fail.error
        assert.ok(fail.status>0 && /building for.*but linking/i.test(fail.stderr),fail.stderr)
        rejectedLinks.push({sdk,other,status:fail.status})
      }
      const file=join(scratch,sdk)
      const bytes=readFileSync(file)
      const details=inspect(bytes,2,platform,specs)
      assert.equal(details.build.sdk,expected)
      if (details.signature) run("/usr/bin/codesign",["--verify",file])
      if (platform===1) assert.ok(details.signature)
      linked.push({sdk,version,target,...details,bytes:bytes.length,sha256:digest(bytes)})
    }
    let host=null
    if (mode==="host") {
      const mac=join(scratch,"macosx")
      assert.equal(digest(readFileSync(mac)),linked[0].sha256)
      const reply=run(mac,[])
      assert.equal(reply,"cases=65536 calls=327680 checksum=c6a18805")
      host={reply,calls:327680}
    }
    return {schema:"hia.offline.apple.link.v1",os:release(),node:process.version,
      compiler,caller:digest(caller),linked,rejectedLinks,wrongPlatformChecks:rejected,host,
      simulatorExecution:null,phoneExecution:null}
  } finally {
    rmSync(scratch,{recursive:true,force:true})
  }
}

export {exercise}
