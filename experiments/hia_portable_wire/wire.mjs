// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
function encodeHiaJson(run,root,capacity,ascii=false,sort=false) {
  // Fixed test graphs only. No foreign accessors, iterators or float callbacks.
  if (typeof ascii !== "boolean" || typeof sort !== "boolean") throw Error("flags")
  if (!(Number.isInteger(capacity) && capacity >= 1 && capacity <= 512)) throw Error("budget")
  const dict = new Map(), values = [undefined], trace = []
  const register = v => {
    if (!dict.has(v)) { dict.set(v,values.length); values.push(v) }
    return dict.get(v)
  }
  function packet(fields,payload=[]) {
    const raw = new Uint8Array(8 + 8*fields.length + 4*payload.length)
    const dv = new DataView(raw.buffer)
    raw.set([72,73,65,87,73,82,48,50])
    fields.forEach((v,i) => dv.setBigUint64(8+i*8, BigInt(v), true))
    payload.forEach((v,i) => dv.setUint32(8+8*fields.length+4*i,v,true))
    return raw
  }
  const integer = v => typeof v === "bigint" || Number.isSafeInteger(v)
  const magnitude = v => v < 0 ? -BigInt(v) : BigInt(v)
  const bits = n => n === 0n ? 0 : n.toString(2).length
  function summary(v) {
    if (v === null) return [0,0,0,0]
    if (typeof v === "boolean") return [1,0,Number(v),0]
    if (integer(v)) return [2,bits(magnitude(v)),Number(v < 0),0]
    if (typeof v === "string") return [4,[...v].length,0,0]
    if (Array.isArray(v)) return [5,v.length,0,0]
    if (v instanceof Map) return [7,v.size,0,0]
    if (typeof v === "object" && Object.getPrototypeOf(v) === Object.prototype) return [7,Object.keys(v).length,0,0]
    throw Error("value kind")
  }
  // HIAWIR02, with immutable-key and summary caches disabled.
  let slots = 2
  while (slots < 2*capacity) slots *= 2
  const size = 32768+(capacity+130)*24+capacity*64+slots*8+2*(capacity+64)+Math.ceil(capacity/8)*4+64+8192
  let out = new Uint8Array(capacity), work = new Uint8Array(size), total = 0
  let request = packet([0,0,register(root),2,0,bits(BigInt(capacity)),capacity,1,+ascii,1,+sort,0])
  for (let i=0;i<1200;i++) {
    const {n,out:o,work:w,steps} = run(request,capacity,3000000,size,true,out,work)
    out = o
    work = w
    total += steps
    if (total > 50000000) throw Error("session steps")
    const dv = new DataView(w.buffer,w.byteOffset,w.length)
    const word = offset => Number(dv.getBigUint64(offset,true))
    if (n!==1) {
      const count = n===2 ? word(112) : 0
      if (count>out.length) throw Error("response extent")
      return {n,bytes:out.slice(0,count),calls:i+1,steps:total,trace}
    }
    const op = word(8), seq = word(16), handle = word(200), index = word(208), count = word(216), part = word(224)
    const v = values[handle]
    let fields = [0,0,0,0], tail = []
    trace.push([op,seq,handle,index,count,part,steps])
    if (op===1) fields = summary(v)
    else if (op===2) {
      const child = Array.isArray(v) ? v[index] : (v instanceof Map ? Array.from(v.entries()) : Object.entries(v))[index][part]
      if (child === undefined) throw Error("missing child")
      fields[0] = register(child)
    } else if (op===3) {
      tail = [...v].slice(index,index+count).map(ch=>ch.codePointAt(0))
      if (tail.length!==count) throw Error("code point count")
      fields[0]=count
    } else if (op===4) {
      if (!integer(v) || index+count > 128) throw Error("invalid limbs")
      for (let j=0;j<count;j++) tail.push(Number((magnitude(v)>>BigInt((index+j)*32))&0xffffffffn))
      fields[0]=count
    } else if (op===5) fields[0]=4300
    else throw Error("unknown opcode "+op)
    request = packet([seq,op,...fields],tail)
  }
  throw Error("observation count")
}

export {encodeHiaJson}
