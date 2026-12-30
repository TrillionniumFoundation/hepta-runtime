// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Structural checks for this single-export profile, never an executable loader.
function inspect(bytes,target,name,family) {
  const v=new DataView(bytes.buffer,bytes.byteOffset,bytes.length)
  const u16=i=>v.getUint16(i,true)
  const u32=i=>v.getUint32(i,true)
  const u64=i=>Number(v.getBigUint64(i,true))
  const check=(ok,field)=>{if (!ok) throw new Error("object "+field)}
  const match=(i,s)=>check(Array.from(s,c=>c.charCodeAt(0)).every((b,k)=>bytes[i+k]===b),"label")
  const x64=target.startsWith("x86_64-")
  const typed=family==="typed"
  let start,size,format
  if (target.includes("linux")) {
    format="ELF"
    match(0,"\x7fELF\x02\x01\x01")
    const table=u64(40), count=typed?5:7
    check(u16(16)===1 && u16(18)===(x64?62:183),"ELF machine")
    check(table+64*count===bytes.length && u16(60)===count && u16(58)===64,"ELF table")
    start=u64(table+88)
    size=u64(table+96)
    const symtab=table+(typed?128:192)
    const strings=u64(symtab+88)
    const sym=u64(symtab+24)+(typed?24:72)
    check(start===64 && u64(symtab+32)===(typed?48:96) && u32(sym+4)===0x10012,"ELF export")
    check(u64(sym+8)===0 && u64(sym+16)===size && sym+24===strings,"ELF definition")
    match(strings+u32(sym),name+"\0")
  } else if (target.includes("apple")) {
    format="Mach-O"
    const mac=target==="arm64-apple-macos13"
    check(u32(0)===0xfeedfacf && u32(4)===0x100000c && u32(12)===1,"Apple machine")
    check(u32(184)===50 && u32(192)===(mac?1:2) && u32(196)===(mac?13:16)*65536,"Apple platform")
    match(104,"__text\0")
    match(120,"__TEXT\0")
    start=u32(152)
    size=u64(144)
    const sym=u32(216), strings=u32(224)
    check(start===320 && start+size<=sym && sym+16===strings && u32(220)===1,"Apple symbols")
    check(u32(sym+4)===0x10f && u64(sym+8)===0 && strings+u32(228)===bytes.length,"Apple export")
    match(strings+u32(sym),"_"+name+"\0")
  } else {
    format="COFF"
    check(u16(0)===(x64?0x8664:0xaa64) && u16(2)===3 && u32(16)===0,"COFF machine")
    match(20,".text\0")
    match(60,".xdata\0")
    match(100,".pdata\0")
    start=u32(40)
    size=u32(36)
    const sym=u32(8), n=u32(12), strings=sym+n*18
    const fn=sym+(x64?0:36), xdata=u32(80), pdata=u32(120), reloc=u32(124)
    check(strings+4<=bytes.length && u32(strings)+strings===bytes.length && n===(x64?2:3),"COFF symbols")
    check(u32(fn+8)===0 && u16(fn+12)===1 && u16(fn+14)===32 && u16(fn+16)===2,"COFF export")
    if (name.length<=8) match(fn,name.padEnd(8,"\0"))
    else {
      check(u32(fn)===0 && u32(fn+4)===4,"COFF long name")
      match(strings+4,name+"\0")
    }
    const rels=x64?3:2
    check(start===(x64?144:140) && start+size<=xdata && xdata+u32(76)===pdata,"COFF sections")
    check(u32(116)===rels*4 && pdata+rels*4===reloc && u16(132)===rels && reloc+10*rels===sym,"COFF .pdata")
    for (let j=0;j<rels;j++) {
      const r=reloc+j*10
      check(u32(r)===j*4 && u32(r+4)===Number(j===rels-1) && u16(r+8)===rels,"COFF relocation")
      check(u32(pdata+j*4)===(x64 && j===1?size:0),"COFF function range")
    }
    if (x64) {
      match(sym+18,"UWDATA\0")
      match(start,"\x48\x81\xec\x48\x02\x00\x00")
      check(u32(76)===8 && u32(xdata)===0x20701 && u32(xdata+4)===0x490107,"Win64 unwind")
    } else {
      match(sym,".text\0")
      match(sym+18,".xdata\0")
      const header=u32(xdata), count=header>>>22&31
      check((header&0x3fffff)*4===size && (header>>>27)===2 && count<=16,"ARM64 unwind")
      check(u32(76)===12+count*4 && u32(start)===0xa9bf7bfd && u32(start+4)===0x910003fd,"ARM64 prologue")
      check(u32(start+8)===0xd14007ff && u32(start+12)===0xf90003ff,"ARM64 page")
      match(pdata-8,"\xe3\xc1\x00\xe1\x81\xe4\xe3\xe3")
      const exits=[]
      for (let j=start;j<start+size;j+=4) if (u32(j)===0xd65f03c0) {
        check(u32(j-8)===0x910003bf && u32(j-4)===0xa8c17bfd,"ARM64 return")
        exits.push((j-start-8)/4)
      }
      check(exits.length===count && exits.every((offset,i)=>
        u32(xdata+4+i*4)===(offset|3<<22)),"ARM64 epilogues")
    }
  }
  check(size>0 && size<=16384 && start+size<=bytes.length && (x64 || size%4===0),"text")
  return {format,start,code:bytes.slice(start,start+size)}
}

export {inspect}
