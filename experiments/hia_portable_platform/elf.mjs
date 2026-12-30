// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
const M = 1048576
const need = (ok,reason)=>{ if (!ok) throw Error(reason) }
const equal = (a,b)=>a.length===b.length && a.every((x,i)=>x===b[i])
const view = bytes=>new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength)
const word = (bytes,i)=>Number(view(bytes).getBigUint64(i,true))

function executable(bytes,entry=0x4000f0) {
  const v = view(bytes)
  need(bytes.length>8192 && bytes.length%65536===0 && v.getUint32(0,true)===0x464c457f &&
       v.getUint16(16,true)===2 && v.getUint16(18,true)===183 &&
       word(bytes,24)===entry && word(bytes,32)===64,"AArch64 image")
  const used = word(bytes,96)
  need(used>8192 && used%4===0 && used<=bytes.length &&
       Math.ceil(used/65536)*65536===bytes.length,"used extent")
  return used
}

function assemble(tool,input,digest) {
  const result = tool(input,M,100000000,M,true)
  need(result.n<=M && result.n>8192,"compiler refusal "+result.n)
  const image = result.out.slice(0,result.n)
  const used = executable(image)
  const body = image.subarray(8192,used)
  return {image,body,record:{source_bytes:input.length,source:digest(input),
    steps:result.steps,bytes:image.length,sha256:digest(image),
    body_bytes:body.length,text:digest(body)}}
}

function bundle(modules) {
  const size = modules.reduce((n,m)=>n+m.image.length,0)
  need(modules.length===11 && size<=4*M,"staging")
  const bytes = new Uint8Array(size)
  let at = 0
  for (const m of modules) {
    bytes.set(m.image,at)
    at += m.image.length
  }
  return bytes
}

function calls(image,starts,lean,moved,growth) {
  const m = lean.split("def calls : ")[1].split("def checked ")[0]
  const expected = Array.from(m.matchAll(/\((\d+), (0x[0-9a-f]+), (\d+)\)/g),
    row=>row.slice(1).map(Number))
  const sites = [9,-8400,9,10,0,1,2,-9004,3,-9004,-9004,4,5,6,-9004,7,8,7,-8980,-8980,8]
  const v = view(image)
  const pcs = []
  let count = 0
  for (let pc=8192;pc<9056;pc+=4) {
    const w = v.getUint32(pc,true)
    if ((w>>>26)!==37) continue
    const [oldPc,oldWord,oldDest] = expected[count]
    const which = sites[count++]
    const target = which<0 ? -which : starts[which]
    const delta = moved.includes(pc) ? growth : 0
    need(pc===oldPc && w===oldWord+delta/4 && target===oldDest+delta &&
         pc+4*(w&0x3ffffff)===target,"BL target")
    if (delta) pcs.push(pc)
  }
  need(count===21 && count===expected.length && equal(pcs,moved),"BL sites")
  return count
}

function link(writer,modules,digest,lean,expected,variant) {
  const staging = bundle(modules)
  const response = writer(staging,4*M,20000000,4*M,true)
  need(response.n===3145728,"writer refusal "+response.n)
  const bytes = response.out.slice(0,response.n)
  const used = executable(bytes,0x2000f0)
  const starts = []
  let at = 9056
  for (const {body} of modules) {
    starts.push(at)
    need(equal(bytes.subarray(at,at+body.length),body),"placed body")
    at += body.length
  }
  const growth = variant ? expected.growth : 0
  need(used===at && used===3138788+growth,"body extent")
  const sites = calls(bytes,starts,lean,variant ? expected.relocations : [],growth)
  const bridge = digest(bytes.subarray(8192,9056))
  const sha256 = digest(bytes)
  const stamp = variant ? expected.image : expected.generations[0]
  need(sha256===stamp && bridge===expected.bridge,"image or bridge mismatch")
  return {bytes,record:{sha256,bridge,bytes:response.n,steps:response.steps,
    staging:staging.length,used,slack:response.n-used,sites}}
}

export {assemble,bundle,link,need,equal,word}
