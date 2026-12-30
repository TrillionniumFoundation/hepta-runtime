// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Independent packing check. Template data is generated from the two
// Python reference functions. Neither a prefix nor a package is executed.
const view = v => new DataView(v.buffer,v.byteOffset,v.byteLength)
const put = (v,i,s) => v.set(Array.from(s,ch=>ch.charCodeAt(0)),i)
const quad = (v,i,n) => view(v).setBigUint64(i,BigInt(n),true)
const word = (v,i,n) => view(v).setUint32(i,n,true)

function hex(s) {
  if (!/^(?:[0-9a-f]{2})+$/.test(s)) throw Error("template hex")
  return Uint8Array.from(s.match(/../g),chunk=>parseInt(chunk,16))
}

function frameInput(mode,a,b) {
  const src = new Uint8Array(9+a.length+b.length)
  src[0] = mode
  quad(src,1,a.length)
  src.set(a,9)
  src.set(b,9+a.length)
  return src
}

function frameModel(mode,a,b) {
  const data = new Uint8Array(32+a.length+b.length)
  put(data,0,"HIAKWB01")
  quad(data,8,a.length)
  quad(data,16,b.length)
  word(data,24,1)
  word(data,28,mode)
  data.set(a,32)
  data.set(b,32+a.length)
  return data
}

function relocatable(text,adapterSize) {
  const names = "\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0"
  const symbols = Math.ceil((64+text.length)/8)*8
  const strings = symbols+72
  const labels = strings+4
  const headers = Math.ceil((labels+names.length)/8)*8
  const elf = new Uint8Array(headers+384)
  const h = (offset,value) => view(elf).setUint16(offset,value,true)
  put(elf,0,"\x7fELF\x02\x01\x01")
  h(16,1)
  h(18,62)
  word(elf,20,1)
  quad(elf,40,headers)
  h(52,64)
  h(58,64)
  h(60,6)
  h(62,4)
  elf.set(text,64)
  elf[symbols+28] = 3
  h(symbols+30,1)
  word(elf,symbols+48,1)
  elf[symbols+52] = 18
  h(symbols+54,1)
  quad(elf,symbols+64,adapterSize)
  put(elf,strings,"\0f0\0")
  put(elf,labels,names)
  function section(i,name,type,flags,offset,size,link,info,align,stride) {
    const d = headers+i*64
    word(elf,d,names.indexOf(name+"\0"))
    word(elf,d+4,type)
    quad(elf,d+8,flags)
    quad(elf,d+24,offset)
    quad(elf,d+32,size)
    word(elf,d+40,link)
    word(elf,d+44,info)
    quad(elf,d+48,align)
    quad(elf,d+56,stride)
  }
  section(1,".text",1,6,64,text.length,0,0,16,0)
  section(2,".symtab",2,0,symbols,72,3,2,8,24)
  section(3,".strtab",3,0,strings,4,0,0,1,0)
  section(4,".shstrtab",3,0,labels,names.length,0,0,1,0)
  section(5,".note.GNU-stack",1,0,labels+names.length,0,0,0,1,0)
  return elf
}

function packageModel(templates,mode,a,b) {
  const [adapter,entry] = templates
  const prefix = hex(adapter.prefix)
  const text = new Uint8Array(prefix.length+a.length+b.length)
  text.set(prefix)
  text.set(a,prefix.length)
  text.set(b,prefix.length+a.length)
  for (const [kind,at] of Object.entries(adapter.holes)) {
    const target = prefix.length + (kind === "semantic" ? a.length : 0)
    word(text,at,target-at-4)
  }
  if (mode===0) return text
  if (mode===1) return relocatable(text,prefix.length)
  if (mode!==2) throw Error("unknown profile")
  const header = hex(entry.prefix)
  const data = new Uint8Array(header.length+text.length)
  data.set(header)
  data.set(text,header.length)
  quad(data,96,data.length)
  quad(data,104,data.length)
  word(data,entry.holes.bundle,header.length-entry.holes.bundle-4)
  return data
}

export {frameInput,frameModel,packageModel,hex}
