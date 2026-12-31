// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Called only after byte-identical replay of the pinned three fixtures.
import {execFileSync} from "node:child_process"
import {mkdtempSync,writeFileSync,readFileSync,rmSync} from "node:fs"
import {join} from "node:path"
import {tmpdir,machine} from "node:os"
import {fileURLToPath} from "node:url"
import assert from "node:assert/strict"

function native(report,objects,digest) {
  assert.equal(process.platform,"linux")
  assert.equal(process.arch,"arm64")
  assert.ok(["arm64","aarch64"].includes(machine()))
  const src=fileURLToPath(new URL("./probe.cpp",import.meta.url))
  assert.equal(digest(readFileSync(src)),"ab913e6c4a41546c59d60e8d730a5816b78b9d2517a3abfa1774da5832a53cf4")
  const expected=report.rows.map(r=>r.numeric.checksum+"\n").join("")
  const scratch=mkdtempSync(join(tmpdir(),"hia-calls-"))
  const opts={cwd:scratch,encoding:"utf8",timeout:60000}
  const invocations=[]
  try {
    for (const kind of ["original","shared","agent"]) {
      const inputs=objects.map((item,i)=>{
        const row=report.rows[i]
        const sha=kind==="original"?row.agent.original.objectSHA256:
          kind==="shared"?row.shared.objectSHA256:row.agent.artifactSHA256
        assert.equal(item.symbol,row.symbol)
        assert.equal(digest(item[kind]),sha)
        const path=join(scratch,kind+"-"+item.symbol+".o")
        writeFileSync(path,item[kind],{mode:0o600,flag:"wx"})
        return path
      })
      const program=join(scratch,kind)
      execFileSync("c++",["-std=c++17","-O2",src,...inputs,"-Wl,-z,noexecstack","-o",program],opts)
      const actual=execFileSync(program,[],opts)
      assert.equal(actual,expected)
      invocations.push({kind,calls:3*65536,prefixChecksums:actual.trim().split("\n").map(Number)})
    }
    return {arch:process.arch,invocations,calls:3*3*65536,timings:null}
  } finally {
    rmSync(scratch,{recursive:true,force:true})
  }
}
export {native}
