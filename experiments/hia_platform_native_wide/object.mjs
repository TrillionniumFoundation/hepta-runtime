// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Restricted object reader for the fixed, hash-checked HIA layouts only.
// Field conventions follow Hepta experiments/hia_arm64_targets/readback.py.
import {section} from "./modules.mjs"
import {need,word} from "../hia_portable_platform/elf.mjs"

function inspect(bytes,j,row,digest) {
  need(bytes.length===row.sizes[j] && digest(bytes)===row.objects[j],"object identity "+row.path)
  const view = new DataView(bytes.buffer,bytes.byteOffset,bytes.length)
  const u16 = i=>view.getUint16(i,true)
  const u32 = i=>view.getUint32(i,true)
  const q = i=>word(bytes,i)
  const name = (pos,bound=bytes.length)=>{
    let end = pos
    while (end<bound && bytes[end]) end++
    need(end>pos && end-pos<=1024 && end<=bytes.length,"symbol length")
    return String.fromCharCode(...bytes.subarray(pos,end))
  }
  let code
  const entries = []
  if (j<2) {
    code = section(bytes)
    const table = q(40)
    const symbols = q(table+152), size = q(table+160), names = q(table+216)
    need(size===24*(1+row.symbols) && symbols+size<=names,"ELF table")
    for (let p=symbols+24;p<symbols+size;p+=24) {
      const kind = bytes[p+4]
      need(u16(p+6)===1 && (kind===2 || kind===18),"ELF visibility")
      entries.push([name(names+u32(p)),kind===18,q(p+8)])
    }
  } else if (j<4) {
    need(u32(0)===0xfeedfacf && u32(4)===0x100000c && u32(12)===1 &&
         u32(192)===j-1 && u32(196)===(j===2 ? 13 : 16)*65536,"Apple platform")
    const start = u32(152), len = q(144), symbols = u32(216), count = u32(220), names = u32(224)
    need(count===row.symbols && start+len<=symbols && symbols+16*count<=names,"Mach-O table")
    code = bytes.subarray(start,start+len)
    for (let i=0;i<count;i++) {
      const p=symbols+16*i, kind=bytes[p+4], at=names+u32(p)
      need(bytes[p+5]===1 && (kind===14 || kind===15) && bytes[at]===95,"Mach-O visibility")
      entries.push([name(at+1),kind===15,q(p+8)])
    }
  } else {
    need(j===4 && u32(0)===0x3aa64 && name(20)===".text","Windows ARM64")
    const start=u32(40), len=u32(36), symbols=u32(8), count=u32(12), names=symbols+18*count
    need(count===2+row.symbols && start+len<=symbols && names+u32(names)===bytes.length,"COFF table")
    code = bytes.subarray(start,start+len)
    for (let p=symbols+36;p<names;p+=18) {
      const kind = bytes[p+16]
      need(u16(p+12)===1 && u16(p+14)===32 && (kind===2 || kind===3) && !bytes[p+17],"COFF visibility")
      entries.push([u32(p)===0?name(names+u32(p+4)):name(p,p+8),kind===2,u32(p+8)])
    }
  }
  const count = entries.length
  need(code.length>0 && code.length%4===0 && count>0 &&
       count===row.symbols && new Set(entries.map(e=>e[0])).size===count &&
       entries.every(e=>e[2]<code.length && e[2]%4===0),"function offsets "+row.path)
  const visible = entries.filter(e=>e[1]).map(e=>e[0]).sort()
  need(JSON.stringify(visible)===JSON.stringify(row.exports),"public names "+row.path)
  return {code,shape:digest(JSON.stringify(entries.map(([n,global])=>[n,global]).sort()))}
}

export {inspect}
