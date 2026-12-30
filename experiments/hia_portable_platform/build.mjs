// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {source,names} from "./source.mjs"
import {assemble,bundle,link,need,equal,word} from "./elf.mjs"

const M = 1048576
const ascii = text=>{
  need(typeof text==="string" && !/[^\x00-\x7f]/.test(text),"ASCII tool source")
  return Uint8Array.from(text,c=>c.charCodeAt(0))
}
const targets = ["aarch64-unknown-linux-gnu","aarch64-linux-android",
                 "arm64-apple-macos13","arm64-apple-ios16.0","aarch64-pc-windows-msvc"]
const expected = "7dc84ddb59c9c7461956937b71e79f6bffb9fe70d35cadc9da452d49a1af2584"

function context(data,interpret,digest) {
  const inputs = source(data)
  const ref = JSON.parse(data.receipt)
  const stream = inputs.join("")
  need(stream.length===2531633 && ref.source===digest(ascii(stream)) &&
       ref.source==="f42080e110e266a785a01cf43ba9a076c94e71246f740eeec7e6bfd297c7b80c","whole input")
  need(ref.generations.length===5 && ref.generations.every(s=>s===expected),"reference")
  for (const [i,role] of names.entries()) {
    const s = inputs[i]
    need(s.startsWith("hia-asm.v1 ") && s.endsWith("\n") && s.length<=M &&
         digest(ascii(s))===ref.modules[role].input,role+" source")
  }
  const route = interpret(inputs[0]), compiler = interpret(inputs[7])
  const writer = interpret(inputs[8]), driver = interpret(inputs[9])
  return {inputs,route,compiler,writer,driver,digest,ref,lean:data.lean}
}

function select(ctx,parts) {
  const stream = ascii(parts.join(""))
  const r = ctx.route(stream,4*M,50000000,4*M,true)
  need(r.n===6 && stream.length>M && stream.length<=4*M,"eleven-module route")
  let cursor = 0
  const raw = parts.map((s,i)=>{
    const start = word(r.out,16*i), count = word(r.out,16*i+8)
    need(start===cursor && count>0 && count<=M && start+count<=stream.length,"bounds")
    cursor += count
    const slice = stream.subarray(start,cursor)
    need(equal(slice,ascii(s)),"HIA source extent")
    return slice
  })
  need(cursor===stream.length && raw.length===11,"coverage")
  return {raw,steps:r.steps}
}

function platform(ctx) {
  const run = text=>ctx.driver(ascii(text),4*M,10000,4*M,true)
  const list = run("targets\n")
  need(list.n===112 && equal(list.out.subarray(0,list.n),ascii(targets.join("\n")+"\n")),"targets")
  const source = ctx.inputs[4]
  const routes = targets.map((target,i)=>{
    const request = target+"\n"+source
    const choice = run(request)
    const header = choice.n & 255
    need((choice.n>>>8)===i+1 && header===target.length+1,"selector")
    const input = ascii(request).subarray(header)
    const result = ctx.route(input,4*M,100000,4*M,true)
    need(equal(input,ascii(source)) && result.n===5,"three-buffer route")
    return {target,selector:choice.n,route:result.n,steps:choice.steps+result.steps}
  })
  const invalid = run("unknown\n")
  need(invalid.n===0xffffffff,"unknown target")
  return {list:list.n,steps:list.steps,routes,invalid:invalid.n}
}

function build(ctx) {
  const {raw,steps} = select(ctx,ctx.inputs)
  const modules = raw.map((src,i)=>{
    const module = assemble(ctx.compiler,src,ctx.digest)
    const ref = ctx.ref.modules[names[i]]
    need(module.record.text===ref.text && module.body.length===ref.bytes,"machine text "+names[i])
    return module
  })
  const {bytes,record} = link(ctx.writer,modules,ctx.digest,ctx.lean,ctx.ref,false)
  const result = {
    stream:ctx.ref.source,stream_bytes:ctx.ref.source_bytes,route_steps:steps,
    modules:Object.fromEntries(modules.map((m,i)=>[names[i],m.record])),
    image:record,platform:platform(ctx),emitted_code_executed:false
  }
  return {bytes,modules,result}
}

export {context,build,ascii,select,platform}
