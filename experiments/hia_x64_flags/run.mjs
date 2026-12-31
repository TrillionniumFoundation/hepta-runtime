// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {createHash} from "node:crypto"
import {readFileSync} from "node:fs"
import {resolve} from "node:path"

const digest=x=>createHash("sha256").update(x).digest("hex")
const local=file=>readFileSync(new URL(file,import.meta.url),"utf8")
const json=x=>process.stdout.write(JSON.stringify(x,null,2)+"\n")
function pinned(inputs,root) {
  const src={}
  for (const [key,[path,id,n,sha]] of Object.entries(inputs)) {
    const bytes=readFileSync(root?resolve(root,path):new URL(path,import.meta.url))
    const blob=createHash("sha1").update("blob "+bytes.length+"\0").update(bytes).digest("hex")
    if (bytes.length!==n || id!==blob || digest(bytes)!==sha) throw Error("dependency "+key)
    src[key]=bytes.toString("utf8")
  }
  return src
}

const [root,mode,...args]=process.argv.slice(2)
const arities={source:0,test:0,numeric:0,tools:1,"arm64-emitter":1,"linux-x64":0,"win32-x64":0}
if (!root || !Object.hasOwn(arities,mode) || args.length!==arities[mode])
  throw Error("usage: node run.mjs HEPTA_ROOT source|test|numeric|tools BUILDER_SOURCE|arm64-emitter BUILDER|linux-x64|win32-x64")
const pin=local("pins.json")
if (digest(pin)!=="dcdc83d84e98aa13ece182567a1149156f3ea7cb8378cef9d77c4c598cd13862") throw Error("pin")
const spec=JSON.parse(pin)
const files=pinned(spec.runtime)
const src=pinned(spec.hepta,root)
const {sources,replay}=await import("./verify.mjs")
const source=sources(src,files,files.lower,digest)
const tools=JSON.parse(files.tools)
if (digest(source)!==tools.command.source) throw Error("compiler")
if (mode==="source") {
  process.stdout.write(source)
} else {
  const state=replay(src,files,source,digest)
  if (JSON.stringify(state.report,null,2)+"\n"!==files.frozen) throw Error("replay")
  if (mode==="test") json(state.report)
  else if (mode==="numeric") {
    const {numeric}=await import("./numeric.mjs")
    json(numeric(state.report,tools.referenceDigests))
  } else if (mode==="tools") {
    const {assemble}=await import("../hia_portable_platform/elf.mjs")
    const {largeBuffers}=await import("../hia_portable_platform_frontend/wide.mjs")
    const {threeBufferProgram}=await import("../hia_arm64_portable/portable.mjs")
    const input=readFileSync(resolve(args[0]))
    if (digest(input)!=="1a0e600690bd3bf661f56654015bb0f9f65a42baa7be468c3720c5d31e2166d7")
      throw Error("builder source")
    const builder=threeBufferProgram(input.toString("utf8"))
    const seed=assemble(builder,input,digest)
    const command=assemble(builder,Buffer.from(source),digest)
    const admit=largeBuffers(src.admit)
    const a=admit(state.core,8388608,400000000,4194304,true)
    const bad=state.core.slice()
    bad[0]=0
    const b=admit(bad,8388608,400000000,4194304,true)
    if (seed.record.sha256!==tools.builder ||
        JSON.stringify(command.record)!==JSON.stringify(tools.command) ||
        tools.core.bytes!==state.core.length || tools.core.steps!==state.steps ||
        digest(state.core)!==tools.core.sha256 || !b.n || a.n!==0 ||
        a.n!==tools.admission.status || a.steps!==tools.admission.steps) throw Error("tool checks")
    json({builder:seed.record.sha256,command:command.record,core:tools.core,
          admission:{status:a.n,steps:a.steps,negative:b.n}})
  } else {
    const {run}=await import("./native.mjs")
    json(run(mode,args[0],tools,files.cpp,state,source,digest))
  }
}
