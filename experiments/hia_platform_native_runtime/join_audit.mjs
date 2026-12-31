// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {need} from "../hia_portable_platform/elf.mjs"
import {labels} from "../hia_portable_platform/probes.mjs"
import {generations,request,image} from "../hia_portable_platform/schedule.mjs"
import {joinHash} from "./bootstrap.mjs"

function checkJoins(ctx,records) {
  const {groups,tool,joiner,set:{digest}}=ctx
  const summary={joiner_body_checks:0,joined_sources:0,fragment_refusals:0,joined_object_pairs:0,
    extra_groups:0,invalid_groups:0,object_calls:0,calls:0}
  const asFrame=(label,bytes)=>digest(request(label,bytes))
  const empty=digest(new Uint8Array())
  let n=0
  const check=(generation,program,wire,status,out,bytes)=>{
    const r=records[n++]
    need(r && r.generation===generation && r.program===program && r.wire===wire &&
         r.status===status && r.output===out && r.bytes===bytes,"join receipt "+n)
    summary.calls++
    if (program===image && status===0) summary.object_calls++
    return r
  }
  for (let gen=0;gen<generations;gen++) {
    const r=check(gen,image,asFrame(labels[0],tool.raw),0,tool.objects[0],tool.sizes[0])
    need(r.body===joiner.original.text && r.bodyBytes===joiner.original.body_bytes,"placed join code")
    summary.joiner_body_checks++
    for (const group of groups) {
      const {info,row,prefix,complete}=group
      check(gen,joinHash,info.request,0,info.source,info.sourceBytes)
      summary.joined_sources++
      if (gen===0) {
        check(gen,joinHash,digest(group.extended),0,info.extra,group.variant.length)
        summary.extra_groups++
        for (const input of group.invalid) {
          check(gen,joinHash,digest(input),75,empty,0)
          summary.invalid_groups++
        }
      }
      for (const [j,label] of labels.entries()) {
        check(gen,image,asFrame(label,prefix),75,empty,0)
        summary.fragment_refusals++
        const frame=asFrame(label,complete)
        for (const origin of ["original","composed"]) {
          const entry=check(gen,image,frame,0,row.objects[j],row.sizes[j])
          need(entry.origin===origin,"comparison order")
        }
        summary.joined_object_pairs++
      }
    }
  }
  need(records.length===n,"trailing join receipts")
  return summary
}

function verifiedJoins(ctx,records) {
  const value=checkJoins(ctx,records)
  need(records.length===175,"join call count")
  for (const mutate of [
    r=>r.pop(),r=>r.push(r[0]),r=>r[0].body="invalid",r=>r.at(-1).origin="original",
    r=>r[5].status=0,r=>r[8].bytes=1,r=>r[16].wire="invalid",r=>r[2].program=image,
    r=>r[100].generation=0,r=>r.at(-1).output="invalid"
  ]) {
    const test=records.map(item=>({...item}))
    mutate(test)
    let refused=false
    try {
      checkJoins(ctx,test)
    } catch (error) {
      refused=error instanceof Error && /^(join receipt \d+|placed join code|comparison order|trailing join receipts)$/.test(error.message)
    }
    need(refused,"join receipt mutation")
  }
  return value
}

export {checkJoins,verifiedJoins}
