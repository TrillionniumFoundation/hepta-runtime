// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync} from "node:fs"
import {resolve} from "node:path"
import {commands,prepare} from "./select.mjs"

import {kit,platforms} from "../hia_call_targets/check.mjs"

const file=name=>readFileSync(new URL(name,import.meta.url),"utf8")
const text=maxLength=>({type:"string",maxLength})
const natural=maximum=>({type:"integer",minimum:0,maximum})
const source={source:text(8192),symbol:text(128)}
const goals={...source,objective:{type:"string",enum:["textBytes","objectBytes"]},
  minimumSaving:natural(Number.MAX_SAFE_INTEGER),inlineLimit:natural(4096)}
function tool(name,description,properties) {
  return {name:"hia_module_"+name,description,inputSchema:{type:"object",properties,
    required:Object.keys(properties),additionalProperties:false}}
}
const selection={...goals,context:text(64),plan:text(4096)}
const hex=bytes=>Array.from(bytes,b=>b.toString(16).padStart(2,"0")).join("")
const catalog=[
  tool("guide","Get a complete HIA module and the call graph optimization protocol.",{}),
  tool("assemble","Read the call graph, baseline object and context digest.",source),
  tool("suggest","Show a shared-expression plan and its verification result. Keep the original.",goals),
  tool("select","Supply an explicit HIAREG02 plan and the prior context digest. Check the final words.",
       selection),
  tool("emit","Recheck a selected plan for every listed platform. No target is executed.",
       {...selection,selectedSHA256:text(64),platforms:{type:"array",items:{type:"string",enum:platforms},
         minItems:1,maxItems:platforms.length,uniqueItems:true}})
]

function moduleTools(tools,example,digest,cross) {
  const guide={
    target:"aarch64-unknown-linux-gnu",platforms,
    syntax:"HIA v2, pure u32, 1 to 6 arguments, 2 to 12 functions, earlier callees, forward edges. Only the export may branch once on parameter equality.",
    example,protocol:[
      "Pass example.arguments to hia_module_suggest. Inspect the original call graph and the equivalence result.",
      "Use the suggestion or write your own HIAREG02. Merge context from the response and plan into example.arguments.",
      "Call hia_module_select. Inspect action, reason, artifactSHA256 and any counterexample. Revise the plan and repeat.",
      "For SelectCandidate, add selectedSHA256 equal to receipt.artifactSHA256 and a platforms list, then call hia_module_emit. Only the Linux ARM64 baseline has a saving estimate.",
      "Use the returned object only after checking its digest. These tools never link, execute or deploy it."],
    context:"Binds the source, exported name, Core, target and original ELF. Recomputed on every request. No persistent state.",
    limits:"Up to 8192 ASCII source bytes. inlineLimit bounds expansion. Only supported polynomial operations are compared. Safety and timing outside the model are unknown.",
    objective:"Select only a strictly smaller verified candidate meeting the specified byte saving. No speed claim."
  }
  function invoke(name,args) {
    if (name==="hia_module_guide") return guide
    const {source,symbol}=args
    const suggest=name==="hia_module_suggest"
    const baseline=name==="hia_module_assemble"
    const request=baseline ? {...args,plan:"",objective:"baseline",minimumSaving:0,inlineLimit:0} :
      suggest ? {...args,plan:""} : args
    let job
    try { job=prepare(tools,source,symbol,digest) }
    catch { throw Object.assign(new Error("module"),{stage:"module_admission"}) }
    const original=job.choose({plan:"",objective:"baseline",minimumSaving:0,inlineLimit:0}).receipt
    const context=digest(JSON.stringify(["hia.module.context.v1",symbol,original.target,
      original.sourceSHA256,original.coreSHA256,original.original.objectSHA256]))
    if (!baseline && !suggest && context!==args.context)
      throw Object.assign(new Error("stale context"),{stage:"stale_context"})
    const {receipt,bytes}=job.choose(request,suggest)
    if (digest(bytes)!==receipt.artifactSHA256 ||
        ((baseline || suggest) && receipt.action!=="KeepBaseline")) throw Error("decision")
    const result={context,receipt}
    if (name==="hia_module_emit") {
      if (receipt.action!=="SelectCandidate" || receipt.artifactSHA256!==args.selectedSHA256)
        throw Object.assign(new Error("decision"),{stage:"selection_required"})
      const approved=cross.original(args).approve(args.plan)
      if (approved.receipt.artifactSHA256!==args.selectedSHA256) throw Error("approval mismatch")
      result.objects=args.platforms.map(target=>{
        const {bytes,record}=approved.output(target)
        if (digest(bytes)!==record.object || !record.proof.equal) throw Error("target")
        return {record,hex:hex(bytes)}
      })
    } else if (!suggest) result.object={target:receipt.target,hex:hex(bytes)}
    return result
  }
  return {catalog,invoke}
}

function openModules(root,read,digest) {
  const raw=file("dependencies.json")
  if (digest(raw)!=="aeb86348e6f132ea6c1ce238ebc27fa33900035647254f0006b03be5627e4340") throw Error("module dependencies")
  const deps=JSON.parse(raw), src={}
  for (const [path,...pin] of Object.values(deps.runtime)) read(new URL(path,import.meta.url),...pin)
  for (const [key,[path,...pin]] of Object.entries(deps.hepta)) src[key]=read(resolve(root,path),...pin)
  const {plan,...options}=JSON.parse(file("plans.json"))[0]
  const example={arguments:{...options,source:file("score.hia")},plan}
  const cross=kit(src,file("../hia_call_targets/x86.hepta.inc"),digest)
  return moduleTools(commands(src),example,digest,cross)
}
export {openModules,moduleTools}
