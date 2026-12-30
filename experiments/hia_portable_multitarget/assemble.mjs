// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {requireAt,ascii,nameFromCore} from "./profile.mjs"

const tags = new Map([
  ["aarch64-unknown-linux-gnu","linux64\n"],
  ["aarch64-linux-android","android\n"],
  ["arm64-apple-macos13","macos13\n"],
  ["arm64-apple-ios16.0","ios16.0\n"]
])
const targets = Object.freeze([...tags.keys()])

// Validate the externally selected target and export against actual object bytes.
// This is a readback of the single-symbol layout emitted by the pinned command.
function readback(bytes,target,name) {
  const check = ok => requireAt(ok,"object-layout")
  const v = new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength)
  const u32 = n => v.getUint32(n,true)
  const u64 = n => Number(v.getBigUint64(n,true))
  function has(pos,expected) {
    check(pos>=0 && pos+expected.length<=bytes.length)
    check(ascii(expected).every((b,i) => bytes[pos+i]===b))
  }
  let start,size
  if (targets.indexOf(target)<2) {
    has(0,"\x7fELF\x02\x01\x01")
    const table=u64(40)
    check(u32(16)===0x00b70001 && table+448===bytes.length)
    check(u32(60)===0x00050007)
    start=u64(table+64+24)
    size=u64(table+64+32)
    const sym=u64(table+192+24), labels=u64(table+256+24)
    check(start===64 && start+size<=sym && sym+96===labels)
    check(u32(sym+72)===4 && u32(sym+76)===0x00010012)
    check(u64(sym+80)===0 && u64(sym+88)===size)
    has(labels,"\0$x\0"+name+"\0")
  } else {
    check(u32(0)===0xfeedfacf && u32(4)===0x0100000c && u32(12)===1)
    check(u32(16)===4 && u32(20)===280 && u32(184)===50)
    const mac = target==="arm64-apple-macos13"
    check(u32(192)===(mac?1:2) && u32(196)===(mac?13:16)*65536)
    has(104,"__text\0")
    has(120,"__TEXT\0")
    start=u32(152)
    size=u64(144)
    const sym=u32(216)
    check(start===320 && start+size<=sym && u32(220)===1 && u32(224)===sym+16)
    check(u32(sym)===1 && u32(sym+4)===0x10f && u64(sym+8)===0)
    check(u32(228)===name.length+3 && sym+16+u32(228)===bytes.length)
    has(sym+16,"\0_"+name+"\0")
  }
  check(size>0 && size<=2464 && size%4===0 && u32(start+size-4)===0xd65f03c0)
  return bytes.slice(start,start+size)
}

function assemble({frontend,command},source,target,symbol) {
  requireAt(tags.has(target),"target")
  requireAt(typeof source==="string" && source.length>0 && source.length<=8192,"source-size")
  const raw=ascii(source)
  const front=frontend(raw,65536,3000000,131072,true)
  requireAt(front.n>0 && front.n<=16384,"frontend",front.n)
  const core=front.out.slice(0,front.n)
  const name=nameFromCore(core,symbol)
  const request=new Uint8Array(8+core.length)
  request.set(ascii(tags.get(target)))
  request.set(core,8)
  const result=command(request,1048576,24000000,1048576,true)
  requireAt(result.n>=320 && result.n<=4096,"command",result.n)
  const bytes=result.out.slice(0,result.n)
  const code=readback(bytes,target,name)
  return {target,name,bytes,code,core,steps:[front.steps,result.steps]}
}

export {assemble,targets}
