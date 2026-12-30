// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Test-only layout model, written by field offsets using Hepta's independent
// experiments/hia_arm64_leaf/leaf.py. Not imported by objects.mjs.

function referenceObject(index,symbol,words) {
  if (!Number.isInteger(index) || index < 0 || index > 4 ||
      !/^[A-Za-z][A-Za-z0-9_]{0,62}$/.test(symbol) || !words.length || words.length > 257 ||
      !words.every(w => Number.isInteger(w) && w >= 0 && w <= 0xffffffff))
    throw new TypeError("reference domain")
  const result = new Uint8Array(4096)
  const view = new DataView(result.buffer)
  const u16 = (i,x) => view.setUint16(i,x,true)
  const u32 = (i,x) => view.setUint32(i,x,true)
  const u64 = (i,x) => view.setBigUint64(i,BigInt(x),true)
  const text = (i,s) => result.set(Array.from(s,c => c.charCodeAt(0)),i)
  const fields = (i,...xs) => xs.forEach((x,j) => u32(i+4*j,x))
  const align = i => Math.ceil(i/8)*8
  const apple = index === 2 || index === 3
  const start = apple ? 320 : 64
  const n = words.length*4
  const end = start+n
  fields(start,...words)

  if (index < 2) {
    const titles = "\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0"
    const names = "\0$x\0"+symbol+"\0"
    const sym = align(end), strings = sym+96, shstr = strings+names.length
    const empty = shstr+titles.length, table = align(empty)
    text(0,"\x7fELF\x02\x01\x01")
    u16(16,1)
    u16(18,183)
    u32(20,1)
    u64(40,table)
    u16(52,64)
    u16(58,64)
    u16(60,6)
    u16(62,4)
    // NULL, local section, mapping symbol $x, global function.
    result[sym+28] = 3
    u16(sym+30,1)
    u32(sym+48,1)
    u16(sym+54,1)
    u32(sym+72,4)
    result[sym+76] = 18
    u16(sym+78,1)
    u64(sym+88,n)
    text(strings,names)
    text(shstr,titles)
    function section(i,name,kind,flags,offset,size,link,info,alignTo,stride) {
      const p = table+64*i
      fields(p,titles.indexOf(name+"\0"),kind)
      u64(p+8,flags)
      u64(p+24,offset)
      u64(p+32,size)
      fields(p+40,link,info)
      u64(p+48,alignTo)
      u64(p+56,stride)
    }
    section(1,".text",1,6,start,n,0,0,16,0)
    section(2,".symtab",2,0,sym,96,3,3,8,24)
    section(3,".strtab",3,0,strings,names.length,0,0,1,0)
    section(4,".shstrtab",3,0,shstr,titles.length,0,0,1,0)
    section(5,".note.GNU-stack",1,0,empty,0,0,0,1,0)
    return result.slice(0,table+384)
  }

  if (apple) {
    const names = "\0_"+symbol+"\0", sym = align(end)
    fields(0,0xfeedfacf,0x100000c,0,1,4,280,0,0)
    fields(32,25,152)
    u64(64,n)
    u64(72,start)
    u64(80,n)
    fields(88,7,7,1,0)
    text(104,"__text")
    text(120,"__TEXT")
    u64(144,n)
    fields(152,start,4,sym,0,0x80000400,0,0,0)
    fields(184,50,24,index-1,(index === 2 ? 13 : 16)*65536,0,0)
    fields(208,2,24,sym,1,sym+16,names.length)
    fields(232,11,80,0,0,0,1,1)
    u32(sym,1)
    result[sym+4] = 15
    result[sym+5] = 1
    text(sym+16,names)
    return result.slice(0,sym+16+names.length)
  }

  u16(0,0xaa64)
  u16(2,1)
  fields(8,end,1)
  text(20,".text")
  fields(36,n,start)
  u32(56,0x60500020)
  const long = symbol.length > 8
  if (long) u32(end+4,4)
  else text(end,symbol)
  u16(end+12,1)
  u16(end+14,32)
  result[end+16] = 2
  const size = 4+(long ? symbol.length+1 : 0)
  u32(end+18,size)
  if (long) text(end+22,symbol+"\0")
  return result.slice(0,end+18+size)
}

export {referenceObject}
