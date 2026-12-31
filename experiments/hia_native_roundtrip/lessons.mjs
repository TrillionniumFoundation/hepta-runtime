// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync,writeFileSync} from "node:fs"
import {join} from "node:path"
import {need} from "../hia_portable_platform/elf.mjs"
import {digest} from "./complete.mjs"

const targets=["aarch64-unknown-linux-gnu","aarch64-linux-android",
  "arm64-apple-macos13","arm64-apple-ios16.0","aarch64-pc-windows-msvc"]
const reportHash="774a76915a23b1d265bb383432bdb4f06881047d649875fb1c5ed4feed37866a"
const linux=[
  "0ab6ce62c320f5454b8f9cfe0611e5c9ce31e33678f0cb078c40c5f0fc54c397",
  "27ef785395cbbb6ddd82bb17bc24eab3d6879e95691046c962309b5e7926fe43",
  "3b5a960dc2b8b2354ab5f3ef6d360e0807296a028ff8168197415e2790b7333c"
]

// These fixed examples contain only identifiers, u8 values and string keys.
// Normalize object-key order only for comparison with the Python receipt.
function sorted(x) {
  if (Array.isArray(x)) return x.map(sorted)
  if (x===null || typeof x!=="object") return x
  return Object.fromEntries(Object.keys(x).sort().map(k=>[k,sorted(x[k])]))
}
function lessons(root,dest,expand,tools,platform) {
  const dir=join(root,"experiments/hia_v2_examples")
  const raw=readFileSync(join(dir,"report.json"))
  need(digest(raw)===reportHash,"reference report")
  const ref=JSON.parse(raw),records=[],objects=[]
  let invocations=0
  for (const [idx,key] of ["inc","dec_sat","double_plus_one"].entries()) {
    function read(version) {
      const name=key+"."+version+".hepta",src=readFileSync(join(dir,name))
      need(digest(src)===ref.source_sha256[name],"pinned lesson "+name)
      return src
    }
    const a=read("v1"),b=read("v2"),expanded=expand(b)
    need(expanded.toString()===a.toString().replace(/^  /gm,""),"v2 expansion")
    const core=tools.parse(a)
    need(digest(JSON.stringify(sorted(JSON.parse(core))))===ref.lessons[key].core_sha256,"host Core")
    need(tools.admit(core).equals(Buffer.alloc(8)) && tools.render(core).equals(a),"admission or render")
    const other=Buffer.from("# 中文\r\n"+b.toString().trimEnd().replaceAll("\n","\r\n"))
    need(expand(other).equals(expanded),"line endings and comments")
    const inputs=[a,b,expanded,other]
    for (const source of inputs) need(tools.parse(source).equals(core),"direct Core")
    const emit=(target,src)=>{
      invocations++
      return platform(Buffer.concat([Buffer.from(target+"\n"),src]))
    }
    const targetsOut=[]
    for (const target of targets) {
      const obj=emit(target,a)
      // The platform router requires the language header first. Route a
      // leading-comment form through the verified HIA expansion above.
      const commented=Buffer.concat([Buffer.from(target+"\n"),other])
      platform(commented,75)
      for (const spelling of [b,expanded,expand(other)])
        need(emit(target,spelling).equals(obj),"object "+key+" "+target)
      targetsOut.push([target,obj.length,digest(obj)])
    }
    // Only a module with an explicit export can be linked by name. Change the
    // two v8 headers in source and separately check the v9 deployment forms.
    const external=v=>Buffer.from(v.toString().replace("program.v8","program.v9")
      .replace(/^(hia-asm.*)\nfn/,"$1\nexports("+key+")\nfn"))
    const pub=external(b),pubCore=tools.parse(pub)
    need(pubCore.equals(tools.parse(external(a))) && tools.admit(pubCore).equals(Buffer.alloc(8)),"export Core")
    const obj=emit(targets[0],pub)
    need(digest(obj)===linux[idx] && emit(targets[0],external(a)).equals(obj),"Linux object")
    objects.push([key,obj])
    records.push({key,expanded:digest(expanded),core:digest(core),exportCore:digest(pubCore),targetsOut})
    if (key==="inc") {
      const tooLarge=Buffer.from(b.toString().replace("const 1","const 256"))
      const status=tools.admit(tools.parse(tooLarge))
      need(status.length===8 && status.readBigUInt64LE()===4294967289n,"out-of-range u8")
    }
  }
  for (const [key,obj] of objects) {
    const file=join(dest,key+".o")
    writeFileSync(file,obj,{flag:"wx",mode:0o400})
    need(readFileSync(file).equals(obj),"object output")
  }
  return {reportHash,linux,records,invocations,headerRefusals:15,rangeRefusals:1}
}
export {lessons}
