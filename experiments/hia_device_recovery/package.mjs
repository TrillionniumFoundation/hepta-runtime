// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Same exact-context patch reader as the adjacent offline flow replay.


function check(ok,why) {
  if (!ok) throw new Error(why)
}

function apply(original,patch,name) {
  const lines=original.split("\n")
  const rows=patch.split("\n")
  check(rows.shift()==="--- a/"+name && rows.shift()==="+++ b/"+name,"patch file")
  const result=[]
  let at=0
  for (let i=0;i<rows.length;) {
    const header=/^@@ -(\d+),(\d+) \+(\d+),(\d+) @@$/.exec(rows[i++])
    check(header,"patch range")
    const [start,removed,target,added]=header.slice(1).map(Number)
    check(start>at && start<=lines.length,"patch position")
    result.push(...lines.slice(at,start-1))
    at=start-1
    check(result.length===target-1,"target")
    while (i<rows.length && !rows[i].startsWith("@@ ")) {
      const op=rows[i][0],body=rows[i++].slice(1)
      check(op===" " || op==="-" || op==="+","edit")
      if(op!=="+") check(lines[at++]===body,"patch context")
      if(op!=="-") result.push(body)
    }
    check(at===start-1+removed && result.length===target-1+added,"length")
  }
  return result.concat(lines.slice(at)).join("\n")
}

const targets={
  "android": [
    "android",
    "aarch64-linux-android"
  ],
  "host": [
    "x86_64g",
    "x86_64-unknown-linux-gnu"
  ],
  "ios": [
    "ios16.0",
    "arm64-apple-ios16.0"
  ],
  "linux": [
    "linux64",
    "aarch64-unknown-linux-gnu"
  ],
  "macos": [
    "macos13",
    "arm64-apple-macos13"
  ]
}

function header(digest) {
  const guard="HIA_PORTABLE_"+digest("mix_bytes").slice(0,20).toUpperCase()+"_H"
  return ["#ifndef "+guard,"#define "+guard,"#include <stdint.h>","#ifdef __cplusplus",'extern "C" {',"#endif",
    "/* Status in high 32 bits, value in low 32 bits. 0 success, 1 size above 65535,",
    " * 2 null nonempty, 3 address wrap, 4 overlap. Supply stable valid storage.",
    " * HIA traps do not return. Earlier writes survive a later trap. */",
    "uint64_t mix_bytes(const uint8_t *input, uint64_t input_size, uint8_t *output, uint64_t output_size, uint32_t arg2, uint32_t arg3);",
    "#ifdef __cplusplus","}","#endif","#endif",""].join("\n")
}

const hex=bytes=>Array.from(bytes,b=>b.toString(16).padStart(2,"0")).join("")
const ascii=s=>Uint8Array.from(s,c=>c.charCodeAt(0))

function rebuild(files,digest,threeBufferProgram,inspect) {
  const patched=apply(files.admission,files.offset.trimEnd(),"core_admission.hepta")
  const merged=files.mutable+patched.slice(patched.indexOf("\n")+1).replace(/^fn f0\(/,"fn f76(")
  check(digest(merged)==="b0063ab5640df321bcc2fec303722eb5bdb73e0b8dda7dae314b94be84fe55d4","mutable backend")
  const source=digest(files.mix)
  check(source==="1316c9201a3c969807da6b391a6b44be4cffe11e41eb4255d8f9504c49bd9dad","application")
  const front=threeBufferProgram(files.front)(ascii(files.mix),65536,6000000,262144,true)
  const core=front.out.slice(0,front.n), coreID=digest(core)
  check(front.n===2876 && coreID==="bf0faade12c5106e34cf50a3e8af3f19d233fbc3da22b5bda86c31bfe0b58f8c","Core")
  const emit=threeBufferProgram(merged)
  const payload={}, functions={}, steps={front:front.steps}
  const packageID="35665aedd33d4961abfcf05136bf1aca48d21693869b02f1692fba70e1c90dac"
  for (const [key,[tag,target]] of Object.entries(targets)) {
    const request=new Uint8Array(8+core.length)
    request.set(ascii(tag+"\n"))
    request.set(core,8)
    const r=emit(request,1048576,36000000,3145728,true)
    check(r.n>140 && r.n<=4096,"object size")
    const obj=r.out.slice(0,r.n)
    const {code}=inspect(obj,target,"mix_bytes","flow")
    payload[key+".o"]=hex(obj)
    steps[key]=r.steps
    functions[key]=Object.freeze({
      abi:"mix_bytes.readbuf-mutbuf-u32-u32.v1",core:"hepta.hia.program.v9",function:"mix_bytes",
      function_sha256:digest(code),object_sha256:digest(obj),package_sha256:packageID,
      source_sha256:source,target
    })
  }
  check(payload["linux.o"]===payload["android.o"],"same ARM ELF")
  payload["mix_bytes.h"]=hex(ascii(header(digest)))
  const kit="5097662b793ccc8d4b56ade8a129d837e04fff9d71db7444f329f3bde1738bba"
  const packet=JSON.stringify({files:payload,kit,source})+"\n"
  check(packet.length===14854 && digest(packet)===packageID,"SDK packet")
  return {core,profiles:Object.freeze(functions),info:{
    kit_identifier:kit,packet_bytes:packet.length,packet_sha256:packageID,
    core_sha256:coreID,steps,profiles:functions
  }}
}

export {rebuild}
