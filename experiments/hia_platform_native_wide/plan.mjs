// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {ascii} from "../hia_portable_platform/build.mjs"
import {source,names} from "../hia_portable_platform/source.mjs"
import {need,equal} from "../hia_portable_platform/elf.mjs"
import {fixed,labels} from "../hia_portable_platform/probes.mjs"
import {image,imageBytes,streamHash,generations,request} from "../hia_portable_platform/schedule.mjs"
import {selected,dispatch} from "../hia_portable_platform_frontend/pipeline.mjs"

const M=1048576
const allIds = Array.from({length:570},(_,i)=>i)
function prepare(data,frontend,refs,matrix,digest,mode) {
  need(mode==="wide" || mode==="all","selection")
  const rows = data.ledger.trimEnd().split("\n").map(JSON.parse)
  const history = JSON.parse(data.receipt)
  need(digest(matrix)==="b1a4f6fad62b1fc290845f86de3e40c2c22d986cf0544370ca6b5eacda3ee077","matrix")
  const deferred = matrix.trimEnd().split("\n").map(JSON.parse)
  const ids = deferred.map(d=>rows.findIndex(r=>d.path===r.path && d.source===r.source))
  need(ids.length===113 && equal([...ids,120,223].sort((a,b)=>a-b),selected),"input identities")
  const inputs = source(data).map(ascii), stream = ascii(source(data).join(""))
  need(rows.length===570 && selected.length===115 && fixed.length===16 &&
       fixed.every(i=>selected.includes(i)),"corpus")
  need(frontend.records.length===115 && equal(frontend.summary.targets,labels) &&
       frontend.records.every((r,i)=>r.id===selected[i] && dispatch[r.route].includes(r.id) &&
       r.path===rows[r.id].path && r.source===rows[r.id].source &&
       r.outputs===digest(rows[r.id].objects.join(""))),"V8 object records")
  need(stream.length===2531633 && digest(stream)===streamHash && history.source===streamHash &&
       history.generations.every(x=>x===image) && history.bytes===imageBytes &&
       generations===5 && refs.length===11,"bootstrap")
  const entries = (mode==="all"?allIds:selected).map(id=>({...rows[id],id}))
  const roles = []
  let offset=9056
  for (const [i,ref] of refs.entries()) {
    const name=names[i], module=history.modules[name], raw=inputs[i]
    need(ref.name===name && ref.start===offset && raw.length===ref.input_bytes &&
         digest(raw)===ref.source && ref.source===module.input && ref.code===module.text &&
         ref.code_bytes===module.bytes && ref.objects.length===5,"role "+name)
    roles.push({id:"module/"+name,path:name,source:ref.source,start:offset,
      symbols:module.functions,exports:[],objects:ref.objects.map(o=>o.sha256),
      sizes:ref.objects.map(o=>o.bytes),code:ref.code,code_bytes:ref.code_bytes,raw})
    offset+=module.bytes
  }
  need(offset===3138788,"complete text")
  const bad = stream.subarray(0,-1)
  const wrong = ascii([source(data)[0].replace("buffer.len(","buffer.na("),
                      ...source(data).slice(1)].join(""))
  need(digest(bad)===history.rejected.no_lf && digest(wrong)===history.rejected.unknown_op,
       "bootstrap refusals")
  return {mode,entries,roles,stream,bad,wrong,frontend,digest}
}

function corpus(row,raw,digest) {
  need(raw.length>0 && raw.length+26<=M && digest(raw)===row.source,"immutable input "+row.id)
  return labels.map(target=>request(target,raw))
}

function counts(rows,digest) {
  const hashes = rows.flatMap(r=>r.objects)
  return {inputs:rows.length,unique_sources:new Set(rows.map(r=>r.source)).size,
    objects:hashes.length,unique_objects:new Set(hashes).size,
    largest_object:Math.max(...rows.flatMap(r=>r.sizes)),
    object_bytes:rows.reduce((v,r)=>v+r.sizes.reduce((a,b)=>a+b,0),0),
    symbols:rows.reduce((v,r)=>v+r.symbols,0),
    exporting:rows.filter(r=>r.exports.length>0).length,
    exports:rows.reduce((v,r)=>v+r.exports.length,0),
    object_ledger:digest(hashes.join(""))}
}

// Derive expectations only from pinned sources, object receipts and the
// selected coverage. A real run separately collects all observed values.
function plan(set) {
  const {mode,entries,roles,digest,frontend}=set
  const wide=counts(entries.filter(r=>selected.includes(r.id)),digest)
  need(wide.object_ledger===frontend.summary.object_ledger && wide.objects===575 &&
       wide.exporting===53 && wide.exports===79,"V8 reference")
  const requestSet=[...entries,...roles], per=counts(requestSet,digest)
  return {
    host:"linux-arm64",mode,targets:labels,source:streamHash,compiler:image,
    generations,rebuilds:generations-1,per_generation:{wide,
      corpus:counts(entries,digest),modules:counts(roles,digest),combined:per},
    objects:generations*per.objects,compared_to_first:(generations-1)*per.objects,
    symbol_tables:generations*per.objects,module_code_checks:generations*roles.length,
    module_code_bytes_per_generation:roles.reduce((s,r)=>s+r.code_bytes,0),
    refused:2*generations,calls:generations*(per.objects+3)+generations-1,
    executed_application_objects:false
  }
}

export {prepare,corpus,counts,plan}
