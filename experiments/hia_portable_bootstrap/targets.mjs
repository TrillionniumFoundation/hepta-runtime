// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// The host passes actual returned buffers between the HIA components.
// This is the numbered three-buffer route only.
const targets = ["aarch64-unknown-linux-gnu","aarch64-linux-android",
                 "arm64-apple-macos13","arm64-apple-ios16.0","aarch64-pc-windows-msvc"]
const M = 1048576
function need(ok,why) {
  if (!ok) throw Error(why)
}
function targetsFor(source,record,tools,ascii,digest,capture) {
  const raw = ascii(source)
  need(digest(raw)===record.source && record.exports.length===0,"private source")
  const tool = tools.driver
  const receipts = []
  // The route to the initial AArch64 image is identical after selection.
  let image,linux
  for (let i=0;i<targets.length;i++) {
    const target = targets[i]
    const payload = ascii(target+"\n"+source)
    const choice = tool(payload,4*M,10000,4*M,true)
    const selector = choice.n>>>8
    const header = choice.n&255
    need(selector===i+1 && header===target.length+1,"selection")
    const input = payload.subarray(header)
    need(input.length===raw.length && input.every((x,j)=>x===raw[j]),"trimmed source")
    if (i===0) {
      const response = tools.assembler(input,M,50000000,M,true)
      need(response.n>=8192 && response.n<=M,"executable")
      const bytes = response.out.subarray(0,response.n)
      image = {bytes:response.n,steps:response.steps,sha256:digest(bytes)}
      // The image goes into the third argument. It is never loaded as code.
      linux = tools.writer(input,4*M,50000000,response.n,true,undefined,bytes)
      need(linux.n>64 && linux.n<=M,"object")
    }
    let output = linux
    if (i!==0) {
      const emit = selector===5 ? tools.windows : tool
      const seed = new Uint8Array(4*M)
      seed[0] = selector
      output = emit(linux.out.subarray(0,linux.n),4*M,50000000,4*M,true,undefined,seed)
    }
    const {out,n,steps} = output
    const sha256 = digest(out.subarray(0,n))
    need(n===record.sizes[i] && sha256===record.objects[i],"object mismatch "+target)
    const v = new DataView(out.buffer)
    if (i<=1) need(v.getUint32(0,true)===0x464c457f && v.getUint16(16,true)===1 &&
                   v.getUint16(18,true)===183,"ELF64")
    else if (i<=3) need(v.getUint32(0,true)===0xfeedfacf && v.getUint32(4,true)===0x100000c &&
                        v.getUint32(12,true)===1,"arm64 Mach-O")
    else need(v.getUint16(0,true)===0xaa64,"COFF")
    if (capture) capture(target,out.slice(0,n))
    receipts.push({target,route_steps:choice.steps,steps,bytes:n,sha256})
  }
  return {path:record.path,source:record.source,symbols:record.symbols,image,objects:receipts}
}

function controls(tools,ascii) {
  const inputs = [
    ["driver","aarch64-unknown-none\ntest\n",4*M,4*M],
    ["assembler","not-source\n",M,M],
    ["writer","wrong",4*M,8192],
    ["frontend","hia-asm.v1 hepta.hia.program.v9 demo\nbad\n",M,M]
  ]
  return inputs.map(([key,text,capacity,size])=>{
    const {n,steps} = tools[key](ascii(text),capacity,1000000,size,true)
    need(n===0xffffffff,"rejection "+key)
    return {key,n,steps}
  })
}

export {targetsFor,controls}
