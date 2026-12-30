// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {names} from "./source.mjs"
import {assemble,bundle,link,need,equal,word} from "./elf.mjs"
import {ascii,select} from "./build.mjs"

// Same reviewed edits as hia_arm64_platform_boot/differential.py.
// They are compiler input only. The immutable interpreter tools never change.
const edits = [
  ["v5","u64",2,"add"],["v5","u64",131072,"sub"],["v5","u64",131072,"sub"],
  ["v43","u64",4294967293,"sub"],["bound","u8",8,"sub"],["v5","u64",33554432,"add"],
  ["v5","u64",65536,"add"],["v5","u64",1048576,"add"],["v40","u64",1048576,"sub"],
  ["v5","u64",8,"add"],["v5","u64",400,"add"]
]
function edit(inputs,index) {
  const [name,ty,k,op] = edits[index]
  const before = "  "+name+":"+ty+' = const() {"value":'+k+"}\n"
  const after = "  savedword:"+ty+' = const() {"value":'+k+"}\n"+
                "  changedby:"+ty+' = const() {"value":1}\n'+
                "  "+name+":"+ty+" = int."+op+".wrap(savedword,changedby)\n"
  const parts = inputs.slice()
  parts[index] = parts[index].replace(before,after)
  need(parts[index]!==inputs[index],"edit")
  return parts
}

function variant(ctx,base,index) {
  const name = names[index]
  const expected = ctx.ref.variants[name]
  const parts = edit(ctx.inputs,index)
  const stream = ctx.digest(ascii(parts.join("")))
  need(stream===expected.stream,"changed source "+name)
  const {raw,steps} = select(ctx,parts)
  const modules = base.slice()
  // Reuse the ten unchanged modules only after comparing all their input bytes.
  for (let i=0;i<modules.length;i++)
    need(equal(raw[i],ascii(ctx.inputs[i]))===(i!==index),"sibling input "+name)
  const changed = assemble(ctx.compiler,raw[index],ctx.digest)
  modules[index] = changed
  const growth = changed.body.length-base[index].body.length
  need(growth===expected.growth && (growth===40 || growth===56),"body growth")
  const {record} = link(ctx.writer,modules,ctx.digest,ctx.lean,expected,true)
  return {name,stream,route_steps:steps,compile_steps:changed.record.steps,growth,
          text:changed.record.text,moved:expected.relocations.length,image:record}
}

const M = 1048576
const denials = ["nine","short","extra","no_lf","unknown_op","dialect","large"]
function reject(ctx,name) {
  const p = ctx.inputs, stream = p.join("")
  const text = {
    nine:()=>p.slice(0,9).join(""),
    short:()=>p.slice(0,-1).join(""),
    extra:()=>stream+p[0],
    no_lf:()=>stream.slice(0,-1),
    unknown_op:()=>stream.replace("buffer.len(","buffer.na("),
    dialect:()=>stream.replace("hia-asm.v1","hia-asm.v2"),
    large:()=>p[0].padEnd(M+1)+"\n"+p.slice(1).join("")
  }[name]()
  const input = ascii(text)
  need(ctx.digest(input)===ctx.ref.rejected[name],"control identity "+name)
  const result = ctx.route(input,4*M,50000000,4*M,true)
  if (name==="unknown_op") {
    need(result.n===6 && word(result.out,0)===0 && word(result.out,8)===p[0].length-1,
         "operation framing")
    const start = input.subarray(0,word(result.out,8))
    const r = ctx.compiler(start,M,1000000,M,true)
    need(r.n===0xffffffff,"operation")
    return {name,phase:"assembler",status:r.n,steps:result.steps+r.steps}
  }
  need(result.n===0,"route refusal "+name+" "+result.n)
  return {name,phase:"route",status:result.n,steps:result.steps}
}

function checks(ctx,base) {
  const variants = names.map((_,i)=>variant(ctx,base,i))
  const rejected = denials.map(name=>reject(ctx,name))
  need(new Set(variants.map(v=>v.image.sha256)).size===11,"distinct variants")
  return {variants,rejected}
}

export {checks,variant,reject,denials}
