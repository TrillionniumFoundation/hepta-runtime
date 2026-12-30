// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {ascii} from "./build.mjs"
import {assemble,need,equal} from "./elf.mjs"

// Synthetic integer-only compiler inputs. Never executed as machine code.
const coefficients = [29,67,101,103,107,109,113]
const fixed = [35,37,39,41,45,51,54,55,60,61,67,77,86,98,120,223]
const labels = ["aarch64-unknown-linux-gnu","aarch64-linux-android",
                "arm64-apple-macos13","arm64-apple-ios16.0","aarch64-pc-windows-msvc"]
const M = 1048576

function sample(k) {
  need(coefficients.includes(k),"coefficient")
  return `hia-asm.v1 hepta.hia.program.v9 scale_count
fn f0(v0:readbuf,v1:mutbuf,v2:mutbuf) -> (u32) effects(read,write,trap) entry(b0)
block b0(v0:readbuf,v1:mutbuf,v2:mutbuf)
  v3:usize = buffer.len(v0)
  v4:u64 = int.cast(v3) {"mode":"wrap"}
  v5:u64 = const() {"value":${k}}
  v6:u64 = int.mul.wrap(v4,v5)
  v7:u64 = const() {"value":17}
  v8:u64 = int.add.wrap(v6,v7)
  v9:u32 = int.cast(v8) {"mode":"wrap"}
  ret(v9)
end
`
}

function mov(bytes,k) {
  const v = new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength)
  let offset = -1
  for (let i=0;i<=bytes.length-4;i+=4) {
    if (v.getUint32(i,true)!==0xd2800009+32*k) continue
    need(offset<0,"one MOVZ X9")
    offset = i
  }
  need(offset>=0,"MOVZ X9 literal")
  return offset
}

function probeSet(ctx,data,interpret) {
  const windows = interpret(ctx.inputs[10])
  const samples = []
  const seen = new Set()
  const reference = []
  for (const k of coefficients) {
    const text = sample(k), raw = ascii(text)
    const selected = ctx.route(raw,4*M,100000,4*M,true)
    need(selected.n===5,"sample route")
    const module = assemble(ctx.compiler,raw,ctx.digest)
    need(module.body.length===160 && mov(module.body,k)===64,"tool literal")
    const linux = ctx.writer(raw,4*M,1000000,module.image.length,true,undefined,module.image)
    need(linux.n>64 && linux.n<=4096,"Linux sample")
    const objects = []
    for (const [i,label] of labels.entries()) {
      const request = ascii(label+"\n"+text)
      const choice = ctx.driver(request,4*M,10000,4*M,true)
      const section = choice.n>>>8
      need(section===i+1 && equal(request.subarray(choice.n&255),raw),"selector")
      let result = linux
      if (section!==1) {
        const tool = section===5 ? windows : ctx.driver
        const work = new Uint8Array(4*M)
        work[0] = section
        result = tool(linux.out.subarray(0,linux.n),4*M,1000000,4*M,true,undefined,work)
      }
      need(result.n>64 && result.n<=4096,"sample output")
      const bytes = result.out.slice(0,result.n)
      const offset = mov(bytes,k)
      const canonical = bytes.slice()
      new DataView(canonical.buffer).setUint32(offset,0xd2800009,true)
      if (k===coefficients[0]) reference.push(canonical)
      need(equal(canonical,reference[i]),"only encoded immediate may change")
      const sha256 = ctx.digest(bytes)
      need(!seen.has(label+sha256),"distinct emitted objects")
      seen.add(label+sha256)
      objects.push({bytes:result.n,mov:offset,sha256})
    }
    const sha256 = ctx.digest(raw)
    need(!data.ledger.includes(sha256),"new sample")
    samples.push({k,source:sha256,objects})
  }
  return samples
}

export {probeSet,coefficients,fixed,labels,sample,mov}
