// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {assemble,targets} from "./assemble.mjs"
import {apple,fixtures,render} from "./cases.mjs"
import {reference} from "../hia_portable_scalars/model.mjs"

function check(ok,msg) {
  if (!ok) throw new Error(msg)
}

const same=(a,b)=>a.length===b.length && a.every((v,i)=>v===b[i])

function runCase(tools,history,digest,spec) {
  const {name,width,params,ops}=spec
  const model=reference(spec)
  const prior=history.objects.find(p=>p.name===name)
  const row={name,width,params:params.length,operations:ops.length,
    native_history:!!prior,code_size:model.code.length,code_sha256:digest(model.code),
    sources:[],objects:{},steps:{}}
  if (prior) check(prior.text_sha256===row.code_sha256,"prior code "+name)
  let core=null
  for (const version of [1,2]) {
    const source=render(spec,version)
    row.sources.push(digest(source))
    for (const target of targets) {
      const out=assemble(tools,source,target,name)
      check(out.name===name && out.target===target,"identity")
      if (!core) core=out.core
      check(same(out.core,core),"Core "+name)
      check(same(out.code,model.code),"code "+name)
      const elf=target.startsWith("aarch64-")
      const expected=elf ? model.bytes : apple(name,model.code,target)
      check(same(out.bytes,expected),"object "+target+" "+name)
      const object=digest(out.bytes)
      if (prior) check(prior.objects[target]===object,"native "+name)
      if (version===1) {
        row.objects[target]=object
        row.steps[target]=[]
      }
      check(row.objects[target]===object,"syntax "+name)
      row.steps[target].push(out.steps)
    }
  }
  row.core_sha256=digest(core)
  check(row.objects[targets[0]]===row.objects[targets[1]],"ELF target pair")
  check(row.objects[targets[2]]!==row.objects[targets[3]],"Apple platform field")
  return row
}

function refusals(tools) {
  const base=fixtures()[0], name=base.name, normal=render(base,2)
  const out={}
  function reject(key,source,stage,wanted=name,target=targets[0],t=tools) {
    try { assemble(t,source,target,wanted) }
    catch (error) {
      check(error.stage===stage,key+" "+error.message)
      out[key]=error.message
      return
    }
    throw new Error("unexpected success "+key)
  }
  reject("implicit_target",normal,"target",name,null)
  reject("simulator",normal,"target",name,"arm64-apple-ios16.0-simulator")
  reject("prefix",normal,"target",name,"macos13\n")
  reject("wrong_symbol",normal,"symbol","other")
  reject("nonascii",normal+"\u00a6","ascii")
  reject("empty","","source-size")
  reject("huge","s".repeat(8193),"source-size")
  reject("syntax","this is not HIA\n","frontend")
  reject("unresolved",normal.replace("ret(added)","ret(ghost)"),"command")
  reject("reserved",normal.replace(name,"main"),"profile","main")
  reject("wrong_exports",normal.replace("\nfn ","\nexports(missing)\nfn "),"profile")
  reject("unknown_op",normal.replace("int.add.wrap","int.div.trunc"),"profile")
  // Inject only fixed, known command responses to exercise binding on readback.
  const mac=assemble(tools,normal,targets[2],name)
  const face={frontend:tools.frontend,command:()=>({out:mac.bytes,n:mac.bytes.length})}
  reject("wrong_platform",normal,"object-layout",name,targets[3],face)
  reject("wrong_object",normal.replace(name,"other"),"object-layout","other",targets[2],face)
  return out
}

function boundary(tools,digest) {
  const spec=fixtures().at(-1)
  const {ops}=spec
  const extra=i=>["var"+i,"add","var"+(i-1),"v"]
  while (ops.length<64) ops.push(extra(ops.length))
  spec.name="z"
  spec.result="var63"
  const target="arm64-apple-macos13"
  const source=render(spec,2)
  const out=assemble(tools,source,target,spec.name)
  const expected=apple(spec.name,reference(spec).code,target)
  check(same(out.bytes,expected),"64 operations and single-letter name")
  ops.push(extra(64))
  try { assemble(tools,render(spec,2),target,spec.name) }
  catch(error) {
    check(error.stage==="profile","65 operations")
    return {target,symbol:spec.name,operations:64,source:digest(source),object:digest(out.bytes),
      steps:out.steps,refusal_65:error.message}
  }
  throw new Error("65 operations accepted")
}

function replay(tools,history,digest) {
  const cases=fixtures().map(spec=>runCase(tools,history,digest,spec))
  const failures=refusals(tools)
  const native=cases.filter(row=>row.native_history).length
  check(native===11 && cases.length===20 && targets.length===4,"coverage")
  return {targets,versions:[1,2],generated_code_executed:false,linked:false,
    functions:cases.length,raw_sources:2*cases.length,object_checks:8*cases.length,
    identical_to_prior_native_object:8*native,failures,boundary:boundary(tools,digest),cases}
}

export {replay}
