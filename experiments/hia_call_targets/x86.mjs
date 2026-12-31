// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {literal,variable,add,sub} from "../hia_portable_choice/polynomial.mjs"

const linux="x86_64-unknown-linux-gnu", windows="x86_64-pc-windows-msvc"
const check=(ok,field)=>{if(!ok)throw Error("x86 "+field)}
const align=n=>Math.ceil(n/8)*8

// Rebuild the container independently from the actual variable-length text.
// No AArch64 bytes are used to construct the expected ELF or COFF.
function verifyLayout(raw,target,symbol) {
  check(target===linux || target===windows,"platform")
  check(/^[A-Za-z][A-Za-z0-9_]{0,62}$/.test(symbol) && raw.length<=4096,"name or size")
  const v=new DataView(raw.buffer,raw.byteOffset,raw.byteLength)
  const win=target===windows
  const size=win?v.getUint32(36,true):Number(v.getBigUint64(Number(v.getBigUint64(40,true))+96,true))
  check(size>=3 && size<=2048 && 64+size<raw.length,"text")
  const end=64+size
  const code=raw.slice(64,end), arr=new Uint8Array(raw.length), d=new DataView(arr.buffer)
  const put16=(i,x)=>d.setUint16(i,x,true),put32=(i,x)=>d.setUint32(i,x,true)
  const label=(i,s)=>arr.set(Uint8Array.from(s,c=>c.charCodeAt(0)),i)
  arr.set(code,64)
  if (win) {
    const long=symbol.length>8
    put16(0,0x8664);put16(2,1);put32(8,end);put32(12,1)
    label(20,".text");put32(36,size);put32(40,64);put32(56,0x60500020)
    if (long) put32(end+4,4)
    else label(end,symbol)
    put16(end+12,1);put16(end+14,32);arr[end+16]=2
    put32(end+18,4+(long?symbol.length+1:0))
    if (long) label(end+22,symbol+"\0")
    check(raw.length===end+22+(long?symbol.length+1:0),"COFF size")
  } else {
    const names="\0.L\0"+symbol+"\0", strings=align(end)+96
    const titles="\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0"
    const sym=strings-96, shstr=strings+names.length, empty=shstr+titles.length, sh=align(empty)
    check(raw.length===sh+384,"ELF size")
    put32(0,0x464c457f);put32(4,0x10102);put16(16,1);put16(18,62)
    put32(20,1);put32(40,sh);put16(52,64);put16(58,64);put16(60,6);put16(62,4)
    arr[sym+28]=3;put16(sym+30,1);put32(sym+48,1);put16(sym+54,1)
    put32(sym+72,4);arr[sym+76]=18;put16(sym+78,1);put32(sym+88,size)
    label(strings,names);label(shstr,titles)
    function section(index,name,kind,flags,pos,n,link,info,alignment,stride) {
      const p=sh+64*index
      put32(p,titles.indexOf(name+"\0"));put32(p+4,kind);put32(p+8,flags)
      put32(p+24,pos);put32(p+32,n);put32(p+40,link);put32(p+44,info)
      put32(p+48,alignment);put32(p+56,stride)
    }
    section(1,".text",1,6,64,size,0,0,16,0)
    section(2,".symtab",2,0,sym,96,3,3,8,24)
    section(3,".strtab",3,0,strings,names.length,0,0,1,0)
    section(4,".shstrtab",3,0,shstr,titles.length,0,0,1,0)
    section(5,".note.GNU-stack",1,0,empty,0,0,0,1,0)
  }
  check(arr.every((b,i)=>raw[i]===b),"layout")
  return code
}

// Interpret only 32-bit integer leaf instructions actually read from .text.
// Other than the two incoming Win64 stack slots and RET no memory is accessed.
function interpret(code,target,arity,mul) {
  const win=target===windows
  check((win || target===linux) && Number.isInteger(arity) && arity>=1 && arity<=6,"ABI")
  const inputs=win?[1,2,8,9,10,11]:[7,6,2,1,8,9]
  const regs=new Map(), trace=[]
  const read=i=>{check(regs.has(i),"undefined register");return regs.get(i)}
  const assign=(i,value)=>{
    check(inputs.includes(i) || i===0,"register")
    regs.set(i,value)
  }
  const d=new DataView(code.buffer,code.byteOffset,code.byteLength)
  let pc=0
  const byte=()=>d.getUint8(pc++)
  const immediate=()=>{const x=d.getUint32(pc,true);pc+=4;return x}
  for (let i=0;i<arity;i++) {
    if (win && i>=4) {
      check(byte()===0x44 && byte()===0x8b && byte()===(i===4?0x54:0x5c) &&
        byte()===0x24 && byte()===8*(i+1),"stack argument")
      trace.push("stack")
    }
    assign(inputs[i],variable(i))
  }
  while (pc<code.length) {
    let op=byte()
    if (op===0xc3) {
      check(pc===code.length,"trailing bytes")
      trace.push("ret")
      return {result:read(0),trace}
    }
    const rex=op>=0x41 && op<=0x47?op&7:0
    if (rex) op=byte()
    const high=(rex&1)*8
    if (op>=0xb8 && op<=0xbf) {
      check(rex<2,"literal prefix")
      assign(op-0xb8+high,literal(immediate()))
      trace.push("const")
      continue
    }
    if (op===0x0f) check(byte()===0xaf,"multiply opcode")
    const mod=byte(),r=(mod>>>3&7)+(rex&4)*2,m=(mod&7)+high
    if (op===0x8d) {
      check((mod&0xc7)===4,"LEA mode")
      const sib=byte(),index=(sib>>>3&7)+(rex&2)*4,base=(sib&7)+high
      check(base!==5 && index!==4,"LEA inputs")
      assign(r,add(read(base),mul(read(index),literal(1<<(sib>>>6)))))
      trace.push("lea")
      continue
    }
    check((mod>>>6)===3 && !(rex&2),"register mode")
    if (op===0x89) {assign(m,read(r));trace.push("copy")}
    else if (op===1 || op===0x29) {
      assign(m,(op===1?add:sub)(read(m),read(r)))
      trace.push(op===1?"add":"sub")
    } else if (op===0x0f) {assign(r,mul(read(r),read(m)));trace.push("mul")}
    else if (op===0x81 || op===0x83) {
      check(r===0,"immediate opcode")
      const x=op===0x81?immediate():(byte()<<24)>>24
      assign(m,add(read(m),literal(x)))
      trace.push("add.i")
    } else throw Error("x86 opcode")
  }
  throw Error("x86 missing RET")
}
export {linux,windows,verifyLayout,interpret}
