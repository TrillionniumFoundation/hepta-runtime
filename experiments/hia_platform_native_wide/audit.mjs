// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {ascii} from "../hia_portable_platform/build.mjs"
import {need,equal} from "../hia_portable_platform/elf.mjs"
import {labels} from "../hia_portable_platform/probes.mjs"
import {image,imageBytes,streamHash,generations} from "../hia_portable_platform/schedule.mjs"
import {selected} from "../hia_portable_platform_frontend/pipeline.mjs"
import {plan,counts,corpus} from "./plan.mjs"

const hash = x=>typeof x==="string" && /^[0-9a-f]{64}$/.test(x)
const list = ascii(labels.join("\n")+"\n")

function validateImage(bytes,digest) {
  need(bytes.length===imageBytes && digest(bytes)===image,"compiler identity")
}

function checkEntry(row,item,raw,frames,digest) {
  need(item.id===row.id && item.path===row.path && item.source===digest(raw) &&
       item.input===raw.length && item.outputs.length===5,"entry "+row.id)
  let shape
  const observed = {...row,objects:[],sizes:[]}
  for (const [j,frame] of frames.entries()) {
    const o = item.outputs[j]
    need(o.target===labels[j] && o.wire===frame.length && o.request===digest(frame) &&
         o.bytes===row.sizes[j] && o.images.length===generations &&
         o.images.every(h=>h===row.objects[j]) && o.matched===generations-1 &&
         o.symbols===row.symbols && equal(o.exports,row.exports) && hash(o.shape) &&
         o.codeBytes>0 && o.codeBytes<o.bytes && o.codeBytes%4===0 && hash(o.text),"object "+row.id+"/"+j)
    if (j===0) shape = o.shape
    else need(o.shape===shape,"cross-target symbol set "+row.id)
    if (j===0 && row.code) {
      need(o.start===row.start && o.codeBytes===row.code_bytes && o.text===row.code &&
           o.inPlace===generations,"in-image "+row.id)
    }
    observed.objects.push(o.images[0])
    observed.sizes.push(o.bytes)
  }
  return observed
}

function audit(set,load,log) {
  const {digest,entries,roles,mode} = set
  const rows = [...entries,...roles]
  need(log.length===rows.length+generations,"log extent")
  const expected = plan(set)
  let calls=0, refused=0, rebuilds=0, symbol_tables=0, compared_to_first=0, module_code_checks=0
  for (let g=0;g<generations;g++) {
    const record=log[g]
    need(record.generation===g && record.compiler===image && record.bytes===imageBytes &&
         record.rebuilt===(g>0) && record.stream===(g ? streamHash : null) &&
         record.targetList===digest(list) && record.refusals.length===2 &&
         record.refusals.every((r,i)=>r.request===digest(i?set.wrong:set.bad) && r.status===75 &&
                              r.output===0),"chain "+g)
    rebuilds+=Number(record.rebuilt)
    refused+=record.refusals.length
    calls+=1+Number(record.rebuilt)+record.refusals.length
  }
  const collected = []
  for (const [i,row] of rows.entries()) {
    const item=log[generations+i]
    const raw=row.raw??load(row.path)
    const hit=checkEntry(row,item,raw,corpus(row,raw,digest),digest)
    collected.push(hit)
    for (const o of item.outputs) {
      calls+=o.images.length
      symbol_tables+=o.images.length
      compared_to_first+=o.matched
      module_code_checks+=o.inPlace??0
    }
  }
  const per_generation={
    wide:counts(collected.filter(r=>selected.includes(r.id)),digest),
    corpus:counts(collected.slice(0,entries.length),digest),
    modules:counts(collected.slice(entries.length),digest),
    combined:counts(collected,digest)
  }
  const value = {
    host:"linux-arm64",mode,targets:labels,source:log[1].stream,compiler:log[0].compiler,
    generations,rebuilds,per_generation,objects:calls-refused-rebuilds-generations,compared_to_first,
    symbol_tables,module_code_checks,
    module_code_bytes_per_generation:log.slice(generations+entries.length)
      .reduce((n,item)=>n+item.outputs[0].codeBytes,0),refused,calls,executed_application_objects:false
  }
  need(JSON.stringify(value)===JSON.stringify(expected),"aggregate")
  return value
}

export {audit,list,validateImage}
