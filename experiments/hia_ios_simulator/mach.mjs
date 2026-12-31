// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Parse the specific thin arm64 files we link. No code is loaded here.
const need=(x,why)=>{if(!x)throw new Error("Mach-O "+why)}

function layout(raw,type,platform) {
  const v=new DataView(raw.buffer,raw.byteOffset,raw.length)
  const u32=i=>v.getUint32(i,true)
  const u64=i=>{
    const n=Number(v.getBigUint64(i,true))
    need(Number.isSafeInteger(n),"address")
    return n
  }
  function name(i,n) {
    need(i>=0 && n>0 && i+n<=raw.length,"string range")
    let value=""
    for (let k=i;k<i+n && k-i<=256;k++) {
      if (!raw[k]) return value
      value+=String.fromCharCode(raw[k])
    }
    return null
  }
  need(u32(0)===0xfeedfacf && u32(4)===0x100000c && u32(8)===0,"arm64")
  need((type===1 || type===2) && u32(12)===type,"file type")
  need(platform===7 || (type===1 && platform===2),"platform argument")
  const count=u32(16), end=32+u32(20)
  need(count>0 && count<=128 && end<=raw.length,"commands")
  let p=32,build,section,symbols,ordinal=0
  for (let k=0;k<count;k++) {
    const cmd=u32(p), length=u32(p+4)
    need(length>=8 && length%8===0 && p+length<=end,"command size")
    if (cmd===0x32) {
      need(!build && length===24+8*u32(p+20),"LC_BUILD_VERSION")
      build={platform:u32(p+8),minimum:u32(p+12),sdk:u32(p+16)}
    } else if ([0x24,0x25,0x2f,0x30].includes(cmd)) throw Error("legacy platform marker")
    else if (cmd===0x19) {
      const n=u32(p+64)
      need(length===72+n*80,"LC_SEGMENT_64")
      for (let j=0;j<n;j++) {
        const i=p+72+j*80
        ordinal++
        if (name(i,16)!=="__text" || name(i+16,16)!=="__TEXT") continue
        need(!section && u32(i+60)===0,"one relocation-free text section")
        section={address:u64(i+32),size:u64(i+40),offset:u32(i+48),ordinal}
      }
    } else if (cmd===2) {
      need(!symbols && length===24,"LC_SYMTAB")
      symbols={offset:u32(p+8),n:u32(p+12),base:u32(p+16),size:u32(p+20)}
    }
    p+=length
  }
  need(p===end && build?.platform===platform && build.minimum===0x100000,"iOS 16.0 target")
  need(section && section.offset>=end && section.size>0 && !(section.offset%4) &&
    section.offset+section.size<=raw.length,"text bounds")
  const {offset,n,base,size}=symbols
  need(offset>=section.offset+section.size && offset+16*n<=base && base+size<=raw.length,"symbol table")
  function locate(symbol,body) {
    let found=0
    for (let j=0;j<n;j++) {
      const i=offset+16*j, str=u32(i)
      if (raw[i+4]!==15 || raw[i+5]!==section.ordinal) continue
      if (name(base+str,size-str)!=="_"+symbol) continue
      const relative=u64(i+8)-section.address
      need(relative>=0 && relative%4===0 && relative+body.length<=section.size,"symbol "+symbol)
      need(body.every((b,k)=>b===raw[section.offset+relative+k]),"machine body "+symbol)
      found++
    }
    need(found===1,"one definition "+symbol)
  }
  return {build,section,locate}
}
export {layout}
