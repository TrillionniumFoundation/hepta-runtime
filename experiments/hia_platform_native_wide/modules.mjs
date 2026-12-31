// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {ascii} from "../hia_portable_platform/build.mjs"
import {names} from "../hia_portable_platform/source.mjs"
import {assemble,need,equal,word} from "../hia_portable_platform/elf.mjs"
import {labels} from "../hia_portable_platform/probes.mjs"
import {request} from "../hia_portable_platform/schedule.mjs"

const M = 1048576

function section(obj) {
  const v = new DataView(obj.buffer,obj.byteOffset,obj.byteLength)
  const u16 = i=>v.getUint16(i,true)
  const u32 = i=>v.getUint32(i,true)
  const table = word(obj,40)
  need(u32(0)===0x464c457f && u16(4)===258 && u16(16)===1 && u16(18)===183 &&
       u16(58)===64 && u16(60)===5 && u16(62)===4 && table+320===obj.length,"Linux ELF")
  const text = table+64
  const size = word(obj,text+32)
  need(u32(text+4)===1 && word(obj,text+8)===6 && word(obj,text+24)===64 &&
       size>0 && size%4===0 && 64+size<=table,"executable section extent")
  return obj.subarray(64,64+size)
}

function emitModules(ctx,interpret,select=names) {
  const windows = interpret(ctx.inputs[10])
  const rows = []
  let start = 9056
  for (const [i,name] of names.entries()) {
    const expected = ctx.ref.modules[name]
    if (select.includes(name)) {
      const input = ascii(ctx.inputs[i])
      const route = ctx.route(input,4*M,50000000,4*M,true)
      need(route.n===5,"three-buffer route "+name+" "+route.n)
      const m = assemble(ctx.compiler,input,ctx.digest)
      need(m.record.source===expected.input && m.record.text===expected.text &&
           m.body.length===expected.bytes,"body "+name)
      const linux = ctx.writer(input,4*M,100000000,m.image.length,true,undefined,m.image)
      need(linux.n>64 && linux.n<=M,"Linux writer "+name+" "+linux.n)
      const elf = linux.out.subarray(0,linux.n)
      need(equal(section(elf),m.body),"Linux code bytes "+name)
      const objects = []
      for (const [j,label] of labels.entries()) {
        const frame = request(label,input)
        const choice = ctx.driver(frame,4*M,10000,4*M,true)
        const which = choice.n>>>8
        need(which===j+1 && equal(frame.subarray(choice.n&255),input),"target header")
        let result = linux
        if (j) {
          const work = new Uint8Array(4*M)
          work[0] = which
          result = (j===4?windows:ctx.driver)(elf,4*M,100000000,4*M,true,undefined,work)
        }
        need(result.n>64 && result.n<=M,"translation "+name+" "+j+" "+result.n)
        objects.push({bytes:result.n,sha256:ctx.digest(result.out.subarray(0,result.n)),
          steps:choice.steps+result.steps})
      }
      rows.push({name,start,source:m.record.source,input_bytes:input.length,
        code:m.record.text,code_bytes:m.body.length,route_steps:route.steps,
        assemble_steps:m.record.steps,objects})
    }
    start += expected.bytes
  }
  need(start===3138788,"packed extent")
  return rows
}

export {section,emitModules}
