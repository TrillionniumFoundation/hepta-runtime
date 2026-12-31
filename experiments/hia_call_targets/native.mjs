// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Only fixed objects bound to the frozen replay can reach the linker.
import {execFileSync} from "node:child_process"
import {mkdtempSync,writeFileSync,readFileSync,rmSync} from "node:fs"
import {join} from "node:path"
import {tmpdir,machine,release} from "node:os"
import assert from "node:assert/strict"

const hosts={
  "linux-x64":"x86_64-unknown-linux-gnu",
  "linux-arm64":"aarch64-unknown-linux-gnu",
  "win32-x64":"x86_64-pc-windows-msvc",
  "win32-arm64":"aarch64-pc-windows-msvc",
  "darwin-arm64":"arm64-apple-macos13"
}

function native(abi,report,objects,prior,probe,digest) {
  assert.ok(Object.hasOwn(hosts,abi))
  assert.equal(process.platform,abi.split("-")[0])
  const win=process.platform==="win32"
  const host=(win?process.env.PROCESSOR_ARCHITEW6432||process.env.PROCESSOR_ARCHITECTURE:machine()).toLowerCase()
  assert.ok((abi.endsWith("arm64")?["arm64","aarch64"]:["x64","amd64","x86_64"]).includes(host))
  const target=hosts[abi],invocations=[]
  const expected=prior.rows.map(r=>r.numeric.checksum+"\n").join("")
  const scratch=mkdtempSync(join(tmpdir(),"hia-target-calls-"))
  const opts={cwd:scratch,encoding:"utf8",timeout:120000,maxBuffer:2**21}
  const put=(name,bytes)=>{
    const file=join(scratch,name)
    writeFileSync(file,bytes,{mode:0o600,flag:"wx"})
    return file
  }
  try {
    const src=put("probe.cpp",probe)
    for (const variant of ["shared","agent"]) {
      const inputs=objects.filter(f=>f.target===target && f.variant===variant).map(f=>{
        const group=report.records.find(row=>row.symbol===f.symbol && row.variant===variant)
        const binding=group.outputs.find(o=>o.target===target)
        assert.equal(digest(f.bytes),binding.object)
        return put(variant+"_"+f.symbol+(win?".obj":".o"),f.bytes)
      })
      assert.equal(inputs.length,3)
      const app=join(scratch,variant+(win?".exe":""))
      if (win) {
        execFileSync("cl.exe",["/nologo","/O2","/std:c++17","/EHsc",src,...inputs,"/Fe"+app],
          {...opts,stdio:["ignore",2,2]})
      } else {
        const flags=process.platform==="darwin"?["-arch","arm64","-mmacosx-version-min=13.0"]:
          ["-Wl,-z,noexecstack"]
        execFileSync("c++",["-O2","-std=c++17",...flags,src,...inputs,"-o",app],opts)
      }
      const actual=execFileSync(app,[],opts).replaceAll("\r\n","\n")
      assert.equal(actual,expected)
      invocations.push({variant,calls:196608,executable:digest(readFileSync(app)),
        prefixChecksums:actual.trim().split("\n").map(Number)})
    }
    return {abi,target,host,release:release(),invocations,calls:393216,speedMeasured:false}
  } finally {
    rmSync(scratch,{recursive:true,force:true})
  }
}
export {native}
