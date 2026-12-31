// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Concrete x86 trace interpreter for the ten fixed bodies. This reader uses
// architectural register numbers, a byte-addressed stack, and arithmetic flags.
// No code is run by the host or constructed from the input.
function need(x) { if (!x) throw Error("fixed trace") }
function trace(body,win,n) {
  const bytes=Uint8Array.from(body.match(/../g),h=>parseInt(h,16))
  const r=new Uint32Array(16)
  const mem=new DataView(new ArrayBuffer(128))
  const sp=48
  const arg=win?[1,2,8,9]:[7,6,2,1,8,9]
  function call(v) {
    r.fill(0x76543210)
    for (let i=0;i<n;i++) {
      if (i<arg.length) r[arg[i]]=v[i]
      else mem.setUint32(sp+(i+1)*8,v[i],true)
    }
    let z=false,c=false,p=0
    while (p<bytes.length) {
      let code=bytes[p++]
      if (code===0xc3) {need(p===bytes.length);return r[0]}
      if (code===0xb8) {
        r[0]=bytes[p]|bytes[p+1]<<8|bytes[p+2]<<16|bytes[p+3]<<24
        p+=4
        continue
      }
      if (code===0xa8) {z=(r[0]&bytes[p++])===0;c=false;continue}
      if (code===0xf7) {need(bytes[p++]===0xd0);r[0]=~r[0];continue}
      if (code===0xc1) {need(bytes[p++]===0xe0);r[0]<<=bytes[p++];continue}
      const word=code===0x66
      if (word) code=bytes[p++]
      const rex=code===0x41||code===0x44?code:0
      if (rex) code=bytes[p++]
      if (code===15) code=0xf00+bytes[p++]
      const mod=bytes[p++],reg=((mod>>>3)&7)+(rex&4?8:0),rm=(mod&7)+(rex&1?8:0)
      if (code===0xf92 || code===0xf93 || code===0xf94) {
        need(mod===(code===0xf94?0xc4:0xc0))
        if (mod===0xc4) r[0]=(r[0]&~0xff00)|(z?256:0)
        else r[0]=(r[0]&~255)|Number(code===0xf92?c:!c)
        continue
      }
      const stack=(mod&0xc7)===0x44
      let at=0
      if (stack) {
        need(bytes[p++]===0x24)
        at=sp+((bytes[p++]<<24)>>24)
      } else need((mod&0xc0)===0xc0)
      if (code===0xc7) {
        need(stack && word && reg===0)
        mem.setUint16(at,bytes[p]|bytes[p+1]<<8,true)
        p+=2
        continue
      }
      if (code===0x89) {
        if (!stack) r[rm]=r[reg]
        else if (word) mem.setUint16(at,r[reg],true)
        else mem.setUint32(at,r[reg],true)
        continue
      }
      const a=r[reg]
      const b=!stack?r[rm]:code===0x80?mem.getUint8(at):word?mem.getUint16(at,true):mem.getUint32(at,true)
      switch (code) {
        case 0x8b:r[reg]=b;break
        case 3:r[reg]=a+b;c=a+b>0xffffffff;z=r[reg]===0;break
        case 0xb:r[reg]=a|b;break
        case 0x23:r[reg]=a&b;break
        case 0x2b:r[reg]=a-b;break
        case 0x33:r[reg]=a^b;break
        case 0x3b:z=a===b;c=a<b;break
        case 0x80:case 0x83:
          need(reg===7 && bytes[p++]===1)
          z=b===1;c=b<1
          break
        case 0xfaf:r[reg]=Math.imul(a,b);break
        case 0xf44:case 0xf45:
          if (z===(code===0xf44)) r[reg]=word?(a&0xffff0000)|b:b
          break
        default:throw Error("trace opcode")
      }
    }
    throw Error("no return")
  }
  return call
}

// Used only after pins, exact object hashes, and independent structural and
// symbolic replay. Each result is compared before computing the checksums.
function numeric(report,expected) {
  const rows=report.records
  const arity=[2,3,6,2,2]
  need(rows.length===10 && expected.length===5)
  const traces=rows.map(({code,target},i)=>{
    const win=(i&1)===1
    need(target===(win?"x86_64-pc-windows-msvc":"x86_64-unknown-linux-gnu"))
    return trace(code,win,arity[i>>>1])
  })
  const v=new Uint32Array(6),acc=new Uint32Array(5)
  const edges=[0,1,2,31,65535,0x7fffffff,0x80000000,0xffffffff]
  let rng=0x4b27c61d
  for (let i=0;i<131072;i++) {
    for (let j=0;j<6;j++) v[j]=rng=(Math.imul(rng,1664525)+1013904223)>>>0
    if (i<4096) {
      for (let j=0;j<4;j++) v[j]=edges[(i>>>(3*j))&7]
      v[4]=edges[(i+3)&7];v[5]=edges[(i>>>4)&7]
    } else {
      if ((i&7)===0) v[1]=v[0]
      if ((i&7)===1) v[2]=v[1]
      if ((i&7)===2) v[5]=v[4]
    }
    const [a,b,c,d,e,f]=v,mask=(d&~c)|e,t=mask^f,p=Math.imul(a+b,t)
    const yes=b!==c?p:t,no=a===b?p-d:mask
    const want=[a<b?Math.imul(a,b):a^b,c&1?b:a,c<d&&(e<=f||f<a)?yes:no,
                Math.min(a+b,0xffffffff),Math.imul(a,65537)+b]
    for (let j=0;j<5;j++) {
      const x=want[j]>>>0
      need(traces[2*j](v)===x && traces[2*j+1](v)===x)
      acc[j]=Math.imul(acc[j],65599)+x
    }
  }
  need(acc.every((x,i)=>x===expected[i]))
  return {interpretedReturns:131072*10,digests:Array.from(acc),nativeCalls:0}
}
export {numeric}
