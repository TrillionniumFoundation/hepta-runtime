// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {ascii} from "../hia_portable_platform/build.mjs"
import {need,equal} from "../hia_portable_platform/elf.mjs"

// Second implementation restricted to these two known sets of source files.
// Renumber declarations and call operands. Block labels and SSA names stay local.
function shifted(head,parts) {
  let s=head, offset=count(head)
  for (const part of parts) {
    s+=part.slice(part.indexOf("\n")+1).replace(/(^fn f|"function":"f)([0-9]+)/gm,
      (_,tag,n)=>tag+(+n+offset))
    offset+=count(part)
  }
  return s
}
function count(s) { return s.match(/^fn /gm)?.length??0 }

function prepareGroups(inputs,catalog,load,joined,original,digest) {
  function read(i) {
    const {path,key}=inputs[i], bytes=load(path)
    need(digest(bytes)===key,"component "+i)
    return bytes.toString("utf8")
  }
  need(joined.length===2 && joined[0].fragment===237 && joined[1].fragment===241,"prefix list")
  return joined.map(item=>{
    const {fragment,whole,helpers,components}=item
    const target=inputs[whole], row=catalog.get(target.path), seen=original.groups[target.path]
    const prefix=read(fragment), complete=read(whole)
    need(!catalog.has(inputs[fragment].path) && complete.startsWith(prefix) &&
         item.source===target.key && target.key===seen.output && seen.functions===row.symbols &&
         equal(components,seen.components) && helpers===seen.helpers && item.rejected_prefixes===5 &&
         equal(item.objects,row.objects),"known component group")
    const cut=complete.indexOf("\nfn f"+(count(prefix)+helpers)+"(")+1
    need(cut>prefix.length,"helper boundary")
    const extra=complete.slice(prefix.length,cut)
    need(count(extra)===helpers && digest(extra)===seen.helper_sha,"project helpers")
    const head=prefix+extra, parts=components.map(read)
    const payload=head+parts.join("")
    const variant=shifted(head,[...parts,parts[0]])
    need(shifted(head,parts)===complete && digest(payload)===seen.input &&
         digest(variant)===seen.extra_group && variant!==complete &&
         complete.split("\n",2)[1]===seen.entry && !complete.includes("\nexports("),"independent join")
    const invalid=[head,head+parts[0].replace("fn f0(","fn f1("),payload.slice(0,-1),
                   payload.replace(/"function":"f[0-9]+"/,'"function":"f900"')]
    return {fragment,whole,row,prefix:ascii(prefix),complete:ascii(complete),
      payload:ascii(payload),variant:ascii(variant),extended:ascii(payload+parts[0]),
      invalid:invalid.map(ascii),info:{fragment,whole,components,helpers,
        prefixBytes:prefix.length,helperBytes:extra.length,sourceBytes:complete.length,
        helper:seen.helper_sha,request:digest(payload),source:target.key,extra:seen.extra_group}}
  })
}

function portable(groups,joiner) {
  return groups.map(g=>{
    const steps=[]
    for (const [raw,expected] of [[g.payload,g.complete],[g.extended,g.variant],
        ...g.invalid.map(input=>[input,null])]) {
      const result=joiner(raw,1048576,100000000,1048576,true)
      need(expected===null ? result.n===0xffffffff :
        result.n===expected.length && equal(result.out.subarray(0,result.n),expected),"V8 source assembly")
      steps.push(result.steps)
    }
    return {...g.info,steps}
  })
}

export {prepareGroups,portable}
