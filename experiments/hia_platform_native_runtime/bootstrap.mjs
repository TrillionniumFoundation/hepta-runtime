// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {context} from "../hia_portable_platform/build.mjs"
import {source} from "../hia_portable_platform/source.mjs"
import {need,equal,assemble} from "../hia_portable_platform/elf.mjs"
import {labels} from "../hia_portable_platform/probes.mjs"
import {request} from "../hia_portable_platform/schedule.mjs"
import {inspect} from "../hia_platform_native_wide/object.mjs"

const M=1048576
const joinHash="12831929484423551fa16eea66bfd7030d332c9cde545fefc4088ce8d9f0698a"

// Use the original region tool, retaining only the first two compiler patches.
function bootstrap(data,join,interpret,digest) {
  const identity="--- unchanged\n+++ unchanged\n"
  const region=source({...data,p2:identity,p3:identity})[7]
  need(digest(region)==="b81d15e97584ca4e89da7808913b2cb69905265f7af052eee024758240b18256","region")
  const first=assemble(interpret(region),join,digest)
  need(first.image.length===65536 && digest(first.image)===joinHash,"trusted join executable")
  const ctx=context(data,interpret,digest)
  const ordinary=assemble(ctx.compiler,join,digest)
  need(equal(ordinary.body,first.body) && !equal(ordinary.image,first.image),"common body")
  const routed=ctx.route(join,4*M,50000000,4*M,true)
  need(routed.n===5,"joiner route")
  const linux=ctx.writer(join,4*M,100000000,ordinary.image.length,true,undefined,ordinary.image)
  need(linux.n>64 && linux.n<=M,"Linux joiner object")
  const elf=linux.out.subarray(0,linux.n)
  const windows=interpret(ctx.inputs[10])
  const objects=[],sizes=[]
  let shape
  for (const [i,label] of labels.entries()) {
    const frame=request(label,join)
    const selector=ctx.driver(frame,4*M,10000,4*M,true).n
    need((selector>>>8)===i+1 && equal(frame.subarray(selector&255),join),"target")
    const work=new Uint8Array(4*M)
    work[0]=i+1
    const result=i===0?linux:(i===4?windows:ctx.driver)(elf,4*M,100000000,4*M,true,undefined,work)
    need(result.n>64 && result.n<=M,"target join object")
    sizes.push(result.n)
    const bytes=result.out.subarray(0,result.n)
    objects.push(digest(bytes))
    const table=inspect(bytes,i,{path:"join",symbols:6,exports:[],sizes,objects},digest)
    if (i===0) {
      shape=table.shape
      need(equal(table.code,first.body),"instructions")
    }
    need(shape===table.shape,"joiner symbol set")
  }
  const info={region:digest(region),original:first.record,ordinary:ordinary.record,sizes,objects}
  return {info,joiner:first.image}
}

export {bootstrap,joinHash}
