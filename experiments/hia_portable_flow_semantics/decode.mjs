// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Decoder only for the fixed unsigned-word profiles. Match complete flag-setting
// idioms. A branch into the middle of any such idiom is outside the model.
const fail=(what,pc)=>{throw new Error(what+" @"+pc)}
const winTarget=t=>t.endsWith("-windows-msvc")
const sext=(x,b)=>x<<(32-b)>>(32-b)

function decode(code,target,family) {
  const x86=target.startsWith("x86_64-"), win=winTarget(target), typed=family==="typed"
  const v=new DataView(code.buffer,code.byteOffset,code.length)
  const u32=i=>v.getUint32(i,true), i32=i=>v.getInt32(i,true)
  const ops=[], entry=x86 ? (win?[1,2,8,9]:[7,6,2,1,8,9]) : [0,1,2,3,4,5]
  const frame=x86 ? (win?584:576) : (typed?(win?4112:4096):576)
  let pc=0
  function add(n,op) {
    if (pc+n>code.length) fail("truncated",pc)
    ops.push({...op,pc,next:pc+n})
    pc+=n
  }
  function mem(n,load,r,at) {
    // Typed slots use 8-byte accesses, with the lowest 16 bytes reserved
    // for platform frame records. The Win64 caller supplies its own stack args.
    const width=typed?8:4
    if (at%width!==0 || at<(typed?16:0) || at+width>(typed?4096:576)) {
      if (!(x86 && win && load && (at===624 || at===632))) fail("slot",pc)
    }
    add(n,{kind:load?"load":"store",r,at})
  }
  function alu(n,op,bits=32) {
    const r=x86 || typed ? 0:9
    const args=[r,r+1,r+2].slice(0,op==="select"?3:op==="not" || op==="flip"?1:2)
    if (bits===1 && !["and","or","flip","eq","ne","lt","le","gt","ge"].includes(op))
      fail("unmodeled one-bit result",pc)
    add(n,{kind:"alu",op,r,args,bits})
  }
  if (x86) {
    if (typed) fail("x64 profile",0)
    const match=(...seq)=>seq.every((x,j)=>code[pc+j]===x)
    if (!match(0x48,0x81,0xec) || u32(3)!==frame) fail("stack allocation",0)
    pc=7
    const cc={0x94:"eq",0x95:"ne",0x92:"lt",0x96:"le",0x97:"gt",0x93:"ge"}
    const arith={0x01:"add",0x29:"sub",0x21:"and",0x09:"or",0x31:"xor"}
    while (pc<code.length) {
      const b=code[pc], p=pc+(b===0x44?1:0)
      if ((code[p]===0x89 || code[p]===0x8b) &&
          (code[p+1]&0xc7)===0x84 && code[p+2]===0x24) {
        const r=((code[p+1]>>>3)&7)+(p===pc?0:8)
        if (!(code[p]===0x8b?[0,1,2]:[0,...entry]).includes(r)) fail("register",pc)
        mem(p-pc+7,code[p]===0x8b,r,i32(p+3))
      } else if (b===0xb8) add(5,{kind:"const",r:0,value:u32(pc+1)})
      else if (arith[b] && code[pc+1]===0xc8) alu(2,arith[b])
      else if (match(0x0f,0xaf,0xc1)) alu(3,"mul")
      else if (match(0x83,0xf0,1)) alu(3,"flip")
      else if (match(0xf7,0xd0)) alu(2,"not")
      else if (cc[code[pc+3]] && match(0x39,0xc8,0x0f,code[pc+3],0xc0,0x0f,0xb6,0xc0))
        alu(8,cc[code[pc+3]])
      else if (match(0x85,0xc0,0x0f,0x45,0xd1,0x89,0xd0))
        add(7,{kind:"alu",op:"select",r:0,args:[0,1,2],bits:32,also:2})
      else if (match(0x85,0xc0,0x0f,0x84)) add(8,{kind:"zero",r:0,to:pc+8+i32(pc+4)})
      else if (b===0xe9) add(5,{kind:"jump",to:pc+5+i32(pc+1)})
      else if (match(0x48,0x81,0xc4) && u32(pc+3)===frame && code[pc+7]===0xc3)
        add(8,{kind:"return",r:0})
      else fail("x86-64 instruction",pc)
    }
  } else {
    if (code.length%4) fail("word alignment",0)
    const linux=target==="aarch64-unknown-linux-gnu"
    const prologue=!typed?[0xd10903ff]:win?[0xa9bf7bfd,0x910003fd,0xd14007ff,0xf90003ff]:
      linux?[0xd14007ff,0xf90003fe]:[0xd14007ff,0xa9007bfd,0x910003fd]
    const epilogue=!typed?[0x910903ff,0xd65f03c0]:win?[0x910003bf,0xa8c17bfd,0xd65f03c0]:
      [linux?0xf94003fe:0xa9407bfd,0x914007ff,0xd65f03c0]
    const starts=seq=>pc+seq.length*4<=code.length && seq.every((x,j)=>u32(pc+4*j)===x)
    if (!starts(prologue)) fail("frame record",0)
    pc=4*prologue.length
    const arithmetic=typed ? {0x8a010000:"and",0xaa010000:"or",0xca010000:"xor",
      0x8b010000:"add",0xcb010000:"sub",0x9b017c00:"mul",0xaa2003e0:"not"} :
      {0x0a0a0129:"and",0x2a0a0129:"or",0x4a0a0129:"xor",0x0b0a0129:"add",
       0x4b0a0129:"sub",0x1b0a7d29:"mul",0x2a2903e9:"not",0x52000129:"flip"}
    const cmp=typed?0xeb01001f:0x6b0a013f
    // CSINC with both sources ZR uses the inverted condition of CSET.
    const inverses={1:"eq",0:"ne",2:"lt",8:"le",9:"gt",3:"ge"}
    function narrow(n,op) {
      if (!typed) return alu(n,op)
      const mask=u32(pc+n)
      if (mask!==0xd3400000 && mask!==0xd3407c00) fail("narrow",pc)
      if (mask===0xd3400000 && op==="not") op="flip"
      alu(n+4,op,mask===0xd3400000?1:32)
    }
    while (pc<code.length) {
      const w=u32(pc), r=w&31, tag=w>>>22
      if (starts(epilogue)) add(epilogue.length*4,{kind:"return",r:0})
      else if ((tag&~1)===(typed?0xf9000000:0xb9000000)>>>22 && ((w>>>5)&31)===31) {
        if (!(typed?r<=5:r<=5 || (r>=9 && r<=11))) fail("register",pc)
        mem(4,!!(tag&1),r,((w>>>10)&4095)*(typed?8:4))
      } else if (typed && r<=5 && w===0xd3407c00+33*r) add(4,{kind:"arg32",r})
      else if (((w&0xffe0001f)>>>0)===(typed?0xd2800000:0x52800009)) {
        const high=u32(pc+4)
        if (((high&0xffe0001f)>>>0)!==(typed?0xf2a00000:0x72a00009) ||
            (typed && (u32(pc+8)!==0xf2c00000 || u32(pc+12)!==0xf2e00000)))
          fail("move-wide",pc)
        add(typed?16:8,{kind:"const",r,value:((w>>>5)&65535)+65536*((high>>>5)&65535)})
      } else if (arithmetic[w]) narrow(4,arithmetic[w])
      else if (w===cmp) {
        const m=u32(pc+4), cond=m>>>12&15
        if (!inverses[cond] || m!==(typed?0x9a9f07e0:0x1a9f07e9)+4096*cond) fail("CSET",pc)
        narrow(8,inverses[cond])
      } else if (starts(typed?[0xf100001f,0x9a821020]:[0x7100013f,0x1a8b1149]))
        narrow(8,"select")
      else if (((w&0xff00001f)>>>0)===(typed?0xb4000000:0x34000009))
        add(4,{kind:"zero",r,to:pc+4*sext(w>>>5,19)})
      else if ((w>>>26)===5) add(4,{kind:"jump",to:pc+4*sext(w,26)})
      else fail("ARM64 instruction "+w.toString(16),pc)
    }
  }
  const at=new Map(ops.map((op,i)=>[op.pc,i]))
  for (const op of ops) if ("to" in op && !at.has(op.to)) fail("branch target",op.pc)
  return {ops,at,entry,frame,x86,win,typed,base:typed?1024:64,stride:typed?16:4}
}

export {decode}
