// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync} from "node:fs"
import {resolve} from "node:path"
import {createHash} from "node:crypto"
import {context,ascii} from "../hia_portable_platform/build.mjs"
import {assemble,need,equal} from "../hia_portable_platform/elf.mjs"
import {threeBufferProgram} from "../hia_arm64_portable/portable.mjs"
import {apply} from "../hia_arm64_flags/flags.mjs"

const digest = x=>createHash("sha256").update(x).digest("hex")
const local = name=>readFileSync(new URL(name,import.meta.url),"utf8")
function pinned(name,sha) {
  const raw = local(name)
  need(digest(raw)===sha,"pinned input "+name)
  return JSON.parse(raw)
}

function inputs(root) {
  const refs = pinned("../hia_portable_platform/inputs.json",
    "3a57143cb47b50442187a972d8fab3cb80c72059702c46c49dcc73b0e5e40ea2")
  const data = {}
  for (const [key,[path,,n,hash]] of Object.entries(refs.inputs)) {
    const b = readFileSync(resolve(root,path))
    need(b.length===n && digest(b)===hash,"input "+key)
    data[key] = b.toString("utf8")
  }
  const ctx = context(data,threeBufferProgram,digest)
  const paths = JSON.parse(local("../hia_portable_choice/inputs.json"))
  const src = {frontend:data.frontend}
  const patches = {}
  for (const key of ["diagnose","shift","trial"]) {
    const [path,sha,n]=paths[key]
    const raw = readFileSync(resolve(root,path))
    need(raw.length===n && createHash("sha1").update("blob "+n+"\0").update(raw).digest("hex")===sha,
         "original "+key)
    src[key]=raw.toString("utf8")
    if (key!=="trial") patches[key]=local("../hia_arm64_flags/"+key+".patch")
  }
  const sources = {
    diagnose:apply(src.diagnose,patches.diagnose,paths.diagnose[0]),
    shift:apply(src.shift,patches.shift,paths.shift[0]),
    compiler:ctx.inputs[7],frontend:ctx.inputs[6],admit:ctx.inputs[3],
    binder:readFileSync(resolve(root,"experiments/hia_arm64_entry_binding/bind.hepta.inc"),"utf8")
  }
  return {sources,ctx,src,paths,patches}
}

function prepare({sources,ctx}) {
  const modules = {}, report = {}
  for (const [name,src] of Object.entries(sources)) {
    const raw = ascii(src)
    const m = assemble(ctx.compiler,raw,digest)
    const result = ctx.writer(raw,4194304,100000000,m.image.length,true,undefined,m.image)
    const obj = result.out.slice(0,result.n)
    need(result.n<4194304 && equal(obj.subarray(64,64+m.body.length),m.body),"body "+name)
    report[name] = {...m.record,object_bytes:result.n,object:digest(obj),
                    bridge:digest(m.image.subarray(240,8192))}
    modules[name] = {src:raw,image:m.image,obj}
  }
  const expected = local("images.json")
  need(digest(expected)==="93f02d8a5ca8cc2e9c0967f2715dc2a1b44412add6601f14e3ac67ff2045acc7" && JSON.stringify(report,null,2)+"\n"===expected,
       "image receipts")
  return {modules,report}
}

export {digest,local,pinned,inputs,prepare}
