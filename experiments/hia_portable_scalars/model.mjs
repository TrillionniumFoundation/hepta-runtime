// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Test only. Reconstruct HIALOW01, A64 words and ELF64 from the fixture
// description without reading the HIA outputs or their instruction words.
// Based on Hepta's hia_arm64_scalar_lowering_native, hia_arm64_scalar
// and hia_machine_aarch64_elf Python reference definitions.
const put = (bytes,offset,s) => bytes.set(Array.from(s,c => c.charCodeAt(0)),offset)
const le = b => new DataView(b.buffer,b.byteOffset,b.length)

function packet(spec) {
  const {width,params,ops,result} = spec
  const bytes = new Uint8Array(192+432*(params.length+ops.length))
  const field = (at,value) => le(bytes).setBigUint64(at,BigInt(value),true)
  put(bytes,0,"HIALOW01")
  field(8,params.length)
  field(16,ops.length)
  field(24,width)
  field(32,result.length)
  put(bytes,64,result)
  function record(index,tag,dest,k,left="",right="") {
    const start = 192+432*index
    for (const [j,v] of [tag,width,k,dest.length,left.length,right.length].entries())
      field(start+8*j,v)
    put(bytes,start+48,dest)
    put(bytes,start+176,left)
    put(bytes,start+304,right)
  }
  params.forEach((name,i) => record(i,0,name,0))
  for (const [j,[dest,op,x,y]] of ops.entries()) {
    const id = params.length+j
    if (op === "const") record(id,1,dest,x)
    else record(id,{add:2,sub:3,mul:4}[op],dest,0,x,y)
  }
  return bytes
}

function instructions({width,params,ops,result}) {
  const words = [0xa9bf7bfd,0x910003fd]
  const push = w => words.push(w)
  const frame = Math.ceil((params.length+ops.length)/2)*16
  const slots = new Map()
  const address = name => push(0xd1000000 | slots.get(name)<<10 | 29<<5 | 16)
  function normalize(r) {
    if (width === 64) return
    push(0xd3400000 | width<<16 | (width-1)<<10 | r<<5 | r)
    push(0xd3400000 | (64-width)<<16 | 63<<10 | r<<5 | r)
  }
  function save(name) {
    normalize(9)
    slots.set(name,8*(slots.size+1))
    address(name)
    push(0xf9000000 | 16<<5 | 9)
  }
  function load(r,name) {
    address(name)
    push(0xf9400000 | 16<<5 | r)
  }
  push(0xd10003ff | frame<<10)
  for (const [i,name] of params.entries()) {
    push(0xaa0003e0 | i<<16 | 9)
    save(name)
  }
  for (const [name,op,x,y] of ops) {
    if (op === "const") {
      const n = BigInt(x)
      for (let i=0;i<4;i++) {
        const part = Number((n >> BigInt(16*i)) & 65535n)
        if (i === 0 || part) push((i ? 0xf2800000 : 0xd2800000) | i<<21 | part<<5 | 9)
      }
    } else {
      load(9,x)
      load(10,y)
      push({add:0xab000000,sub:0xeb000000,mul:0x9b007c00}[op] | 10<<16 | 9<<5 | 9)
    }
    save(name)
  }
  load(0,result)
  normalize(0)
  words.push(0x910003bf,0xa8c17bfd,0xd65f03c0)
  const code = new Uint8Array(words.length*4)
  words.forEach((w,i) => le(code).setUint32(4*i,w,true))
  return {code,frame}
}

function elf(symbol,code) {
  const align = n => Math.ceil(n/8)*8
  const labels = "\0.text\0.rela.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0"
  const names = "\0$x\0"+symbol+"\0"
  const sym = align(64+code.length), strings = sym+96, shstr = strings+names.length
  const empty = shstr+labels.length, table = align(empty)
  const bytes = new Uint8Array(table+7*64), view = le(bytes)
  const h = (i,v) => view.setUint16(i,v,true)
  const w = (i,v) => view.setUint32(i,v,true)
  const q = (i,v) => view.setBigUint64(i,BigInt(v),true)
  put(bytes,0,"\x7fELF\x02\x01\x01")
  h(16,1)
  h(18,183)
  w(20,1)
  q(40,table)
  h(52,64)
  h(58,64)
  h(60,7)
  h(62,5)
  bytes.set(code,64)
  bytes[sym+28] = 3
  h(sym+30,1)
  w(sym+48,1)
  h(sym+54,1)
  w(sym+72,4)
  bytes[sym+76] = 18
  h(sym+78,1)
  q(sym+88,code.length)
  put(bytes,strings,names)
  put(bytes,shstr,labels)
  function section(i,name,type,flags,offset,size,link,info,alignment,stride) {
    const s = table+i*64
    w(s,labels.indexOf(name+"\0"))
    w(s+4,type)
    q(s+8,flags)
    q(s+24,offset)
    q(s+32,size)
    w(s+40,link)
    w(s+44,info)
    q(s+48,alignment)
    q(s+56,stride)
  }
  section(1,".text",1,6,64,code.length,0,0,16,0)
  section(2,".rela.text",4,0,sym,0,3,1,8,24)
  section(3,".symtab",2,0,sym,96,4,3,8,24)
  section(4,".strtab",3,0,strings,names.length,0,0,1,0)
  section(5,".shstrtab",3,0,shstr,labels.length,0,0,1,0)
  section(6,".note.GNU-stack",1,0,empty,0,0,0,1,0)
  return bytes
}

function reference(spec) {
  const {code,frame} = instructions(spec)
  return {code,frame,packet:packet(spec),bytes:elf(spec.name,code)}
}

export {reference}
