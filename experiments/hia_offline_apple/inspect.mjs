// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Independent inspection of our thin objects and the three linked probes.
import assert from "node:assert/strict"

function inspect(raw,type,platform,specs) {
  const u32=i=>raw.readUInt32LE(i)
  const u64=i=>{
    const v=Number(raw.readBigUInt64LE(i))
    assert.ok(Number.isSafeInteger(v))
    return v
  }
  const name=(p,n)=>{
    const end=raw.indexOf(0,p)
    assert.ok(end>=p && end<p+n)
    return raw.toString("latin1",p,end)
  }
  assert.deepEqual([u32(0),u32(4),u32(8),u32(12)],[0xfeedfacf,0x100000c,0,type])
  const end=32+u32(20), count=u32(16)
  assert.ok(count>0 && count<129 && end<=raw.length)
  let p=32,ordinal=0,build,section,sym,signature=false
  for (let k=0;k<count;k++) {
    const cmd=u32(p),n=u32(p+4)
    assert.ok(n>=8 && !(n%8) && p+n<=end)
    assert.ok(![0x24,0x25,0x2f,0x30].includes(cmd))
    if (cmd===0x32) {
      assert.ok(!build && n===24+8*u32(p+20))
      build={platform:u32(p+8),minimum:u32(p+12),sdk:u32(p+16)}
    } else if (cmd===0x19) {
      const parts=u32(p+64)
      assert.equal(n,72+80*parts)
      for (let j=0;j<parts;j++) {
        ordinal++
        const i=p+72+80*j
        if (name(i,16)!=="__text" || name(i+16,16)!=="__TEXT") continue
        assert.ok(!section && !u32(i+60))
        section={ordinal,address:u64(i+32),length:u64(i+40),pos:u32(i+48)}
      }
    } else if (cmd===2) {
      assert.ok(!sym && n===24)
      sym={start:u32(p+8),count:u32(p+12),base:u32(p+16),size:u32(p+20)}
    } else if (cmd===0x1d) {
      assert.ok(!signature && n===16 && u32(p+12)>0 && u32(p+8)+u32(p+12)<=raw.length)
      signature=true
    }
    p+=n
  }
  assert.equal(p,end)
  assert.equal(build.platform,platform)
  assert.equal(build.minimum,(platform===1?13:16)*65536)
  assert.ok(type===1 ? build.sdk===0 : build.sdk>=build.minimum)
  assert.ok(section.pos>=end && !(section.pos%4) && section.length>0 &&
    section.pos+section.length<=sym.start && sym.start+16*sym.count<=sym.base &&
    sym.base+sym.size<=raw.length)
  if (type===1) {
    assert.equal(section.pos,320)
    assert.equal(sym.count,1)
    assert.equal(section.length,specs[0].body.length)
  }
  const found=new Set()
  for (let j=0;j<sym.count;j++) {
    const i=sym.start+16*j
    if (raw[i+4]!==15 || raw[i+5]!==section.ordinal) continue
    const s=u32(i)
    assert.ok(s<sym.size)
    const label=name(sym.base+s,sym.size-s)
    const spec=specs.find(item=>"_"+item.symbol===label)
    if (!spec) continue
    assert.ok(!found.has(label))
    const d=u64(i+8)-section.address
    assert.ok(d>=0 && !(d%4) && d+spec.body.length<=section.length)
    assert.deepEqual(raw.subarray(section.pos+d,section.pos+d+spec.body.length),spec.body)
    found.add(label)
  }
  assert.equal(found.size,specs.length)
  return {build,signature,matched:found.size}
}
export {inspect}
