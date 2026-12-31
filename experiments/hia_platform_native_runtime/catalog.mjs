// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {need} from "../hia_portable_platform/elf.mjs"
import {prepare,counts,plan} from "../hia_platform_native_wide/plan.mjs"
import {prepareGroups} from "./compose.mjs"
import {joinHash} from "./bootstrap.mjs"

const pins={
  "source": [
    "hia_runtime_corpus/sources.jsonl",
    "d547257cbf30a0320fb557f81177295ff2636edac62df4e50a08b5a7a517856b"
  ],
  "extra": [
    "hia_arm64_runtime_objects/extra.json",
    "14c40fa6f17e6e8925b04d8348e57b2c4c8ee555306521c4b68641577f5f8d7e"
  ],
  "ledger": [
    "hia_arm64_runtime_targets/runtime.jsonl",
    "9f6032ea5a4a2f01d22feaae050e218c36cb0d1418fcf1add5b9e622300daa1a"
  ],
  "groups": [
    "hia_arm64_runtime_targets/joins.json",
    "24d874daba4e4617d9815f47a0275fe5841de3f1f5e1671e086e3993654d2fb9"
  ],
  "join": [
    "hia_arm64_runtime_owned/join.hepta.inc",
    "e37fbeab0b2b03d486094d9387e491f630a8a9d600ce32d7c9e2adcc6044b226"
  ],
  "protocol": [
    "hia_arm64_runtime_owned/joins.json",
    "5506181c310c4b055cdbca56a56b2ed309170539fea846389bfa44c8ffe0e402"
  ]
}
const pilots=[232,233,234,235,236,238,239,240,242,791,792,793,794,795]
const lines=raw=>raw.toString("utf8").trimEnd().split("\n").map(JSON.parse)

function catalog(data,front,modules,reader,joiner,digest,mode) {
  need(mode==="full" || mode==="pilot","selection")
  const pilot=mode==="pilot"
  const parts={}
  for (const [key,[path,sha]] of Object.entries(pins)) {
    const bytes=reader.h("experiments/"+path)
    need(digest(bytes)===sha,"reference "+path)
    parts[key]=bytes
  }
  const matrix=reader.h("experiments/hia_arm64_deferred/matrix.jsonl").toString("utf8")
  const base=prepare(data,front,modules,matrix,digest,pilot?"wide":"all")
  const baseRows=lines(parts.source), extra=JSON.parse(parts.extra)
  const manifest=baseRows.concat(extra).map(([path,key,kind],i)=>({path,key,kind,i}))
  const orig=JSON.parse(parts.protocol)
  need(orig.tool===joinHash && baseRows.length===791 && extra.length===5 &&
       manifest.filter(x=>x.kind==="fragment").map(x=>x.i).join()==="237,241","runtime order")
  const paths=new Map(manifest.map(item=>[item.path,item]))
  const runtime=lines(parts.ledger)
  const index=new Map(runtime.map(r=>[r.path,r]))
  need(paths.size===796 && runtime.length===794 && index.size===794 &&
       base.entries.every(r=>!paths.has(r.path)),"path cardinality")
  for (const item of manifest) {
    if (item.kind==="fragment") need(!index.has(item.path),"fragment")
    else need(index.get(item.path)?.source===item.key,"path "+item.i)
  }
  const load=path=>{
    const r=paths.get(path)
    return r ? (r.i<791 ? reader.r : reader.x)(path) : reader.h(path)
  }
  const groups=prepareGroups(manifest,index,load,JSON.parse(parts.groups),orig,digest)
  const rows=runtime.map(r=>({...r,id:"r/"+paths.get(r.path).i}))
    .filter(r=>!pilot || pilots.includes(paths.get(r.path).i))
  need(rows.length===(pilot?14:794),"complete Runtime cases")
  const tool={id:"tool/join",path:"experiments/"+pins.join[0],raw:parts.join,
    symbols:6,exports:[],source:pins.join[1],sizes:joiner.sizes,objects:joiner.objects}
  need(joiner.original.source===tool.source && joiner.original.sha256===joinHash &&
       joiner.original.text===joiner.ordinary.text && tool.objects.length===5,"fixed joiner")
  const entries=[...base.entries,...rows,tool]
  const set={...base,mode,entries}
  return {set,tool,joiner,load,groups,hepta:base.entries,runtime:rows}
}

function totals(ctx,stats,more) {
  const {set,hepta,runtime}=ctx
  const cross=counts(hepta.concat(runtime),set.digest)
  const ordinary=counts(runtime,set.digest)
  if (set.mode==="full") {
    need(cross.inputs===1364 && cross.unique_sources===1145 &&
         ordinary.unique_sources===639 && ordinary.exporting===9 && ordinary.exports===12 &&
         ordinary.object_bytes===676297539,"runtime and union")
  }
  return {mode:set.mode,image:stats.compiler,stream:stats.source,
    generations:stats.generations,rebuilds:stats.rebuilds,hepta:counts(hepta,set.digest),
    runtime:ordinary,cross,modules:stats.per_generation.modules,
    primary_objects:stats.objects,compared_to_first:stats.compared_to_first,
    symbols_checked:stats.symbol_tables,module_code_checks:stats.module_code_checks,
    primary_ledger:stats.per_generation.combined.object_ledger,joiner:joinHash,
    additional:more,calls:stats.calls+more.calls,objects_including_rechecks:stats.objects+more.object_calls,
    executed_applications:false}
}

function expected(ctx) {
  return totals(ctx,plan(ctx.set),{joiner_body_checks:5,joined_sources:10,fragment_refusals:50,
    joined_object_pairs:50,extra_groups:2,invalid_groups:8,object_calls:105,calls:175})
}

export {catalog,totals,expected}
