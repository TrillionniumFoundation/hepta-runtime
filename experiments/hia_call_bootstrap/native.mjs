// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Trusted offline CI only. No stdin, external proposals or target execution.
import {spawnSync} from "node:child_process"
import {readFileSync,writeFileSync,mkdtempSync,rmSync,openSync,closeSync} from "node:fs"
import {tmpdir,machine,release} from "node:os"
import {join} from "node:path"
import assert from "node:assert/strict"
import {keys} from "./pipeline.mjs"
import {standalone,sameCommand,seedHash} from "../hia_flag_native/standalone.mjs"

const images={
  x64:"97421702ccbf657e011d4f3b0da34fe2d859ad49c894d7a8f2848faef0fe709e",
  shift:"a0f9c8144dc4e0d6512e3066b9768eb61a0aca2a7b9a8672cb67ea0062e276bb",
  seven:"1b68c57ba45c65cca29044f00b94e724e466cc13891e63b7e35fea55f78e3728"
}

function native(ctx,builderPath,admissionPath,admissionHash,prior,digest) {
  assert.equal(process.platform,"linux")
  assert.equal(process.arch,"arm64")
  assert.ok(["aarch64","arm64"].includes(machine()))
  assert.match(admissionHash,/^[0-9a-f]{64}$/)
  const root=mkdtempSync(join(tmpdir(),"hia-call-bootstrap-"))
  const put=(name,data,expected)=>{
    assert.equal(digest(data),expected)
    const b=Buffer.from(data)
    assert.ok(b.length>=64 && b.readUInt32LE(0)===0x464c457f && b[4]===2 && b[5]===1)
    assert.ok([2,3].includes(b.readUInt16LE(16)) && b.readUInt16LE(18)===183)
    const path=join(root,name)
    writeFileSync(path,b,{flag:"wx",mode:0o700})
    assert.equal(digest(readFileSync(path)),expected)
    return path
  }
  // Use regular files even for the large self-build input and binary outputs.
  function invoke(command,input,refuse=false) {
    const inPath=join(root,"in"),outPath=join(root,"out")
    writeFileSync(inPath,input,{mode:0o600})
    const fd=openSync(inPath,"r")
    let out,r
    try {
      out=openSync(outPath,"w",0o600)
      r=spawnSync(command,[],{cwd:root,stdio:[fd,out,"pipe"],timeout:90000,maxBuffer:1<<20})
    } finally {
      closeSync(fd)
      if (out!==undefined) closeSync(out)
    }
    if (r.error) throw r.error
    assert.equal(r.signal,null)
    const bytes=readFileSync(outPath)
    if (refuse) {
      // selfhost_exec maps the rejection sentinel (above output capacity)
      // to exit 75. Other failure modes are not valid rejections.
      assert.equal(r.status,75)
      assert.equal(bytes.length,0)
      return r.status
    }
    assert.equal(r.status,0,command+" exit "+r.status)
    return bytes
  }
  try {
    const seed=readFileSync(builderPath)
    const boot=standalone(ctx.programs.builder,digest)
    assert.ok(seed.equals(boot.image))
    let builder=put("g0",seed,seedHash)
    const admit=put("admission",readFileSync(admissionPath),admissionHash)
    const reviews=[]
    const {built,frames,invalid,report}=ctx.check((core,key)=>{
      const status=invoke(admit,core)
      assert.equal(status.length,4)
      const admission=status.readUInt32LE()
      reviews.push({key,input:digest(core),admission})
      return {admission}
    })
    // Only the admission runner and its instruction accounting differ.
    const expected=structuredClone(prior)
    expected.host="linux-arm64"
    for (const key of keys) delete expected.tools[key].admitSteps
    delete expected.refusal.admitSteps
    assert.deepEqual(report,expected)
    assert.equal(digest(built.builder),report.tools.builder.elf)
    const generations=[digest(seed)]
    const paths={},writers={}
    for (let gen=1;gen<=3;gen++) {
      const next=invoke(builder,boot.raw)
      assert.ok(next.equals(seed))
      builder=put("g"+gen,next,seedHash)
      generations.push(digest(next))
      for (const key of keys) {
        const bytes=invoke(builder,ctx.programs[key])
        sameCommand(built[key],bytes)
        assert.equal(digest(bytes),images[key])
        writers[key]??=[]
        writers[key].push(digest(bytes))
        if (gen===3) paths[key]=put(key,bytes,images[key])
      }
    }
    const outputs=[]
    for (const {name,input,bytes,row} of frames) {
      const split=invoke(paths[name],input),joint=invoke(paths.seven,input)
      assert.ok(split.equals(bytes) && joint.equals(split))
      outputs.push({symbol:row.symbol,target:row.target,variant:row.variant,
        input:digest(input),split:digest(split),joint:digest(joint)})
    }
    const statuses={}
    for (const input of invalid) {
      const rc=invoke(paths.seven,input,true)
      statuses[rc]=(statuses[rc]??0)+1
    }
    return {schema:"hia.call.bootstrap.native.v1",platform:process.platform,machine:machine(),
      release:release(),admissionHash,reviews,generations,writers,outputs,
      comparisons:outputs.length,objectEmissions:2*outputs.length,
      rejections:invalid.length,statuses,applicationRuns:0,speedMeasured:false}
  } finally {
    rmSync(root,{recursive:true,force:true})
  }
}
export {native}
