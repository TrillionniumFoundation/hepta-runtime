// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// A reader only for these pinned ELF64 objects and their NDK-linked PIEs.
const need=(ok,reason)=>{if(!ok)throw Error("ELF "+reason)}

function elf(data,type,machine) {
  const view=new DataView(data.buffer,data.byteOffset,data.length)
  const u16=i=>view.getUint16(i,true)
  const u32=i=>view.getUint32(i,true)
  const u64=i=>{
    const n=Number(view.getBigUint64(i,true))
    need(Number.isSafeInteger(n),"address")
    return n
  }
  function string(i,end) {
    need(i>=0 && i<end && end<=data.length,"string")
    let s=""
    for (;i<end;i++) {
      if (!data[i]) return s
      need(s.length<1024,"name length")
      s+=String.fromCharCode(data[i])
    }
    throw Error("unterminated ELF name")
  }
  need(u32(0)===0x464c457f && u32(4)===0x00010102 && u16(16)===type &&
    u16(18)===machine && u32(20)===1 && u32(48)===0,"type and machine")
  const sh=u64(40), count=u16(60), sections=[]
  need(u16(52)===64 && u16(58)===64 && count>0 && sh+64*count<=data.length,"sections")
  for (let j=0;j<count;j++) {
    const p=sh+j*64
    const row={index:j,type:u32(p+4),flags:u64(p+8),addr:u64(p+16),pos:u64(p+24),
      size:u64(p+32),link:u32(p+40),align:u64(p+48),stride:u64(p+56)}
    need(row.type===8 || row.pos+row.size<=data.length,"section range")
    sections.push(row)
  }
  const read=(table,offset)=>string(table.pos+offset,table.pos+table.size)
  const names=sections[u16(62)]
  for (const s of sections) s.name=read(names,u32(sh+s.index*64))
  function section(label) {
    const matches=sections.filter(s=>s.name===label)
    need(matches.length===1,label)
    return matches[0]
  }
  const code=section(".text")
  need(code.type===1 && (code.flags&7)===6 && code.align>=4 && code.size,"text")
  const syms=section(".symtab"), strings=sections[syms.link], defined=[]
  need(syms.type===2 && syms.stride===24 && syms.size%24===0 && strings.type===3,"symbols")
  for (let j=24;j<syms.size;j+=24) {
    const p=syms.pos+j, index=u16(p+6)
    if (type===1) need(index===code.index,"external dependency")
    if (index===code.index && data[p+4]===0x12) defined.push({
      name:read(strings,u32(p)),offset:u64(p+8)-code.addr,size:u64(p+16)
    })
  }
  function body(symbol,bytes) {
    const list=defined.filter(s=>s.name===symbol)
    need(list.length===1 && list[0].size===bytes.length,"size "+symbol)
    const start=list[0].offset
    need(start>=0 && start+bytes.length<=code.size &&
      bytes.every((b,i)=>b===data[code.pos+start+i]),"body "+symbol)
  }
  return {u16,u32,u64,sections,section,code,defined,body,read,string}
}

function inspectObject(bytes,machine,symbol,code) {
  const f=elf(bytes,1,machine)
  need(!f.u16(56) && !f.u64(24) && f.code.pos===64 && f.code.size===code.length &&
    f.defined.length===1,"single function")
  for (const s of f.sections) {
    if (s.type===4 || s.type===9) need(s.size===0,"relocation")
    if (s!==f.code) need(!(s.flags&7),"extra allocated section")
  }
  f.body(symbol,code)
}

function inspectImage(bytes,machine,specs,api) {
  const {u16,u32,u64,code,string,body,section,read}=elf(bytes,3,machine)
  const ph=u64(32), count=u16(56)
  need(u16(54)===56 && count>0 && ph+56*count<=bytes.length,"program headers")
  const loads=[]
  let interpreter,stack=false,relro=false
  for (let j=0;j<count;j++) {
    const p=ph+j*56
    const kind=u32(p), flags=u32(p+4), pos=u64(p+8), addr=u64(p+16), size=u64(p+32)
    need(pos+size<=bytes.length,"program range")
    if (kind===1) {
      const align=u64(p+48)
      need(align>=16384 && align%16384===0 && pos%align===addr%align &&
        (flags&3)!==3,"LOAD alignment or WX")
      loads.push({pos,addr,size,flags,align})
    }
    if (kind===3) interpreter=string(pos,pos+size)
    if (kind===0x6474e551) stack=(flags&1)===0
    if (kind===0x6474e552) relro=true
  }
  need(stack && relro && interpreter==="/system/bin/linker64","stack, RELRO or loader")
  need(loads.some(s=>s.flags===5 && code.pos>=s.pos && code.pos+code.size<=s.pos+s.size &&
    code.addr===s.addr+code.pos-s.pos),"executable text mapping")
  const dynamic=section(".dynamic"), strings=section(".dynstr"), needed=[]
  need(dynamic.stride===16 && dynamic.size%16===0,"dynamic")
  for (let p=dynamic.pos;p<dynamic.pos+dynamic.size;p+=16) {
    const tag=u64(p), val=u64(p+8)
    if (tag===0) break
    if (tag===1) needed.push(read(strings,val))
    need(tag!==22 && (tag!==30 || !(val&4)),"TEXTREL")
  }
  need(needed.includes("libc.so") && needed.every(n=>["libc.so","libdl.so","libm.so"].includes(n)),
    "Bionic dependencies "+needed)
  const note=section(".note.android.ident")
  need(note.type===7 && note.size>=24 && u32(note.pos)===8 && u32(note.pos+4)>=4 &&
    u32(note.pos+8)===1 && string(note.pos+12,note.pos+20)==="Android" &&
    u32(note.pos+20)===api,"Android API note")
  for (const item of specs) body(item.symbol,item.code)
  return {api,machine,interpreter,needed,segment_alignments:loads.map(x=>x.align),
    stack_executable:false,text_relocations:false,matched_bodies:specs.length}
}
export {inspectObject,inspectImage}
