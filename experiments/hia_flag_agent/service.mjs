// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {endpoint} from "../hia_scalar_agent/protocol.mjs"
import {service} from "../hia_scalar_agent/selection.mjs"
import {openModules} from "../hia_call_plans/agent.mjs"
import {threeBufferProgram,portableTools} from "../hia_arm64_portable/portable.mjs"
import {commandProgram} from "../hia_portable_multitarget/command.mjs"
import {merge} from "../hia_portable_multitarget/join.mjs"
import {derive,profile} from "../hia_portable_multitarget/derive.mjs"
import {objectAssembler,targets} from "../hia_portable_objects/objects.mjs"
import {referenceObject} from "../hia_portable_objects/reference.mjs"
import {build} from "../hia_portable_flow_targets/build.mjs"
import {assemble} from "../hia_portable_flow_targets/assemble.mjs"
import {tools} from "../hia_arm64_flags/flags.mjs"
import {link} from "../hia_x64_flags/link.mjs"
import {verifyLayout,windows,linux} from "../hia_call_targets/x86.mjs"
import {compare,armModel} from "../hia_x64_flags/model.mjs"
import {interfaceFor} from "./choice.mjs"

const requireMatch=x=>{if(!x)throw Error("binding disagreement")}
const same=(a,b)=>a.length===b.length && a.every((x,i)=>x===b[i])
const ascii=s=>Uint8Array.from(s,c=>c.charCodeAt(0))

function classic({root,scalar,digest,read,file}) {
  if (file("portable_multitarget/command.mjs")!==derive(file("arm64_portable/portable.mjs")) ||
      file("portable_multitarget/profile.mjs")!==profile(file("portable_scalars/scalar.mjs")))
    throw Error("scalar derivation")
  const commands={frontend:threeBufferProgram(scalar.frontend),command:commandProgram(merge(scalar,digest))}
  const {diagnose}=portableTools(scalar.diagnose,scalar.trial)
  const base=service({commands,diagnose,build:objectAssembler(scalar.shift)},digest)
  return {base,modules:openModules(root,read,digest)}
}

function flagTools({files,file,json,scalar,digest}) {
  const patches={shift:file("arm64_flags/shift.patch"),diagnose:file("arm64_flags/diagnose.patch")}
  const arm=tools(scalar,patches,json("portable_choice/inputs.json"),digest)
  const compiler=link(scalar.shift,patches.shift,file("call_targets/x86.hepta.inc"),
                      file("x64_flags/lower.hepta.inc"),digest)
  const flow=build(files,digest,threeBufferProgram)
  const front=flow.front(ascii(compiler),1048576,100000000,1048576,true)
  requireMatch(front.n===212746 && digest(front.out.slice(0,front.n))===
    "41dae9f673a7ab5551067ac1dd352044e7733acb8b54fbc1133b711374b2a888")
  const x64=threeBufferProgram(compiler)
  const saved=json("x64_flags/results.json")
  const pinned=json("arm64_flags/bindings.json")
  const proposals=json("arm64_flags/plans.json")
  const originals=json("portable_flow_targets/results.json").rows
  requireMatch(saved.armBindings===digest(file("arm64_flags/bindings.json")))
  const fixtures=pinned.cases.map(item=>{
    const {key,name,source,core,plan}=item
    const known=originals.find(o=>o.key===key && o.name===name)
    const sourceText=files[key],proposal=proposals[key]
    requireMatch(digest(sourceText)===source && known.source[1]===source &&
                 known.core===core && digest(proposal)===plan)
    // Reproduce the exact v1 sibling recorded by portable_flow_targets.
    const params=sourceText.match(/fn \w+\(([^)]*)\)/)[1]
    const alternate=sourceText.replace("hia-asm.v2","hia-asm.v1").replace("(*)","("+params+")")
      .replace(/const (\d+)/g,'const() {"value":$1}')
    requireMatch(digest(alternate)===known.source[0])
    return {...item,sourceText,alternate,proposal,choices:known.outputs}
  })
  // Only the immutable 2*5*11 baseline objects can enter this process-local cache.
  const cache=new Map()
  function original(fixture,row) {
    const id=[fixture.input,row.family,row.target].join("/")
    if (!cache.has(id)) {
      const o=assemble(flow,fixture.sourceText,row.family,row.target,fixture.name)
      requireMatch(o.code.length===row.code_bytes && digest(o.code)===row.text &&
        o.bytes.length===row.size && digest(o.bytes)===row.object &&
        digest(o.core)===fixture.core && JSON.stringify(JSON.parse(
          String.fromCharCode(...o.core)).functions[0])===JSON.stringify(fixture.program))
      cache.set(id,o.bytes)
    }
    const bytes=cache.get(id)
    requireMatch(digest(bytes)===row.object)
    return bytes.slice()
  }
  function proposed(fixture,target,plan,words) {
    const i=targets.indexOf(target)
    if (i>=0) {
      const {rejected,bytes}=arm.assemble(target,plan)
      const pin=fixture.objects[i]
      requireMatch(!rejected && pin.target===target && digest(bytes)===pin.sha256 &&
                   same(bytes,referenceObject(i,fixture.name,words)))
      const body=bytes.slice(pin.offset,pin.offset+words.length*4)
      const view=new DataView(body.buffer,body.byteOffset,body.length)
      const actual=words.map((_,j)=>view.getUint32(4*j,true))
      requireMatch(digest(body)===pin.text && same(actual,words))
      armModel(actual,fixture.arity)
      return {bytes,body}
    }
    requireMatch(target===linux || target===windows)
    const pin=saved.records.find(r=>r.key===fixture.key && r.target===target)
    const r=x64(ascii(target+"\n"+plan),1048576,1000000,1048576)
    requireMatch(!r.rejected && digest(r.bytes)===pin.object && pin.core===fixture.core &&
                 pin.source===fixture.source && pin.plan===fixture.plan && pin.name===fixture.name)
    const body=verifyLayout(r.bytes,target,fixture.name)
    const state=compare(words,body,fixture.arity,target===windows)
    requireMatch(Buffer.from(body).toString("hex")===pin.code &&
                 digest(JSON.stringify(state.state))===pin.state &&
                 same(state.reads,pin.reads) && same(state.writes,pin.writes))
    return {bytes:r.bytes,body}
  }
  return interfaceFor({fixtures,platforms:[...targets,linux,windows],diagnose:arm.explain,
    digest,original,proposed,bindings:[saved.armBindings,digest(file("x64_flags/results.json"))]})
}

function make(context) {
  const {base,modules}=classic(context)
  const flags=flagTools(context)
  function create() {
    const dispatch=endpoint(base,{
      catalog:[...modules.catalog,...flags.catalog],
      invoke:(name,args)=>name.startsWith("hia_module_flags_")?
        flags.invoke(name,args):modules.invoke(name,args)
    })
    return line=>{
      const reply=dispatch(line)
      if (reply?.result?.serverInfo) {
        reply.result.serverInfo.name="hia-flags-agent"
        reply.result.instructions+=" Use hia_module_flags_guide for seven-target conditional plans."
      }
      return reply
    }
  }
  return {create}
}
export {make}
