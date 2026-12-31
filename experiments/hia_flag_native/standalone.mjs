// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// A dedicated 1 MiB command. Never change an emitted image or a bound check.
import {threeBufferProgram} from "../hia_arm64_portable/portable.mjs"
import {assemble,need} from "../hia_portable_platform/elf.mjs"

const M=1048576
const seedHash="54c6f1dc152e09303f7c5bd792201782e206e0d76acf10020d2979f4d542b47a"
function commandSource(original,digest) {
  need(digest(original)==="05f02eb68ce04219be587f8b08a178dbf827b54c8823d212e755744d3f841731",
    "original assembler")
  const first=original.indexOf("\nfn f55("), last=original.indexOf("\nfn f56(")
  need(first>0 && last>first,"startup generator")
  let body=original.slice(first,last)
  // f49 records contain (MOVK, register, halfword, immediate). Change only
  // x25/x26's halfword 1 from 64 to 16. The physical guard areas stay intact.
  for (const [v,r] of [[12,25],[16,26]]) {
    const op=n=>"  v"+v+':u64 = const() {"value":'+(5*2**48+r*2**32+65536+n)+'}'
    need(body.split(op(64)).length===2,"startup operand")
    body=body.replace(op(64),op(16))
  }
  const result=original.slice(0,first)+body+original.slice(last)
  need(digest(result)==="1a0e600690bd3bf661f56654015bb0f9f65a42baa7be468c3720c5d31e2166d7",
    "dedicated source")
  return result
}

function sameCommand(before,after) {
  const read=(a,i)=>new DataView(a.buffer,a.byteOffset,a.length).getUint32(i,true)
  need(before.length===after.length && before.length>=8192,"image size")
  for (const [i,r] of [[0x3e8,25],[0x3f0,26]]) {
    need(read(before,i)===0xf2a00800+r && read(after,i)===0xf2a00200+r,"capacity instruction")
  }
  need(before.every((b,i)=>i===1001 || i===1009 || b===after[i]),"unrelated command change")
}

function standalone(original,digest) {
  const src=commandSource(original,digest)
  const raw=Uint8Array.from(src,c=>c.charCodeAt(0))
  const old=threeBufferProgram(original),compiler=threeBufferProgram(src)
  const refused=[]
  for (const [out,work] of [[4*M,4*M],[4*M,M],[M,4*M],[M,M-1]]) {
    const a=old(raw,out,32,work,true), b=compiler(raw,out,32,work,true)
    need(a.n===0xfffffffe && a.n===b.n && a.steps===b.steps,"size control")
    refused.push({out,work,n:b.n,steps:b.steps})
  }
  const before=assemble(old,raw,digest)
  const after=assemble(compiler,raw,digest)
  sameCommand(before.image,after.image)
  need(before.record.sha256==="540a5e5aea3bf655b58d2aa95aa5d8c9b83461e7ce04b3a4d629725261f5af5e" &&
    after.record.sha256===seedHash,"standalone seed")
  const record={...after.record,prior:before.record.sha256,refused}
  return {raw,compiler,image:after.image,record}
}

function retained(boot,modules,digest) {
  const commands={}
  for (const [name,m] of Object.entries(modules)) {
    const fresh=assemble(boot.compiler,m.src,digest)
    sameCommand(m.image,fresh.image)
    commands[name]={...fresh.record,prior:digest(m.image)}
  }
  return {seed:boot.record,commands}
}
export {standalone,retained,commandSource,sameCommand,seedHash}
