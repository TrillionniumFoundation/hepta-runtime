// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Feed the original version.hepta through both HIA selectors, the
// assembler, the platform writer, and (if needed) a target converter.
import {ascii} from "./build.mjs"
import {assemble,need,equal} from "./elf.mjs"

const M = 1048576
function direct(ctx,data,interpret,selected) {
  const record = JSON.parse(data.ledger.split("\n")[567])
  need(record.path==="experiments/hia_x64_additional/version.hepta" &&
       ctx.digest(ascii(data.version))===record.source,"original version.hepta")
  const list = ctx.driver(ascii("targets\n"),4*M,10000,4*M,true)
  need(list.n===112,"target list")
  const labels = String.fromCharCode(...list.out.subarray(0,list.n)).trimEnd().split("\n")
  need(labels.length===5 && (selected===undefined || labels.includes(selected)),"target")
  const windows = interpret(ctx.inputs[10])
  const objects = []
  let bytes
  for (const [i,target] of labels.entries()) {
    if (selected!==undefined && selected!==target) continue
    const frame = ascii(target+"\n"+data.version)
    const choice = ctx.driver(frame,4*M,10000,4*M,true)
    const section = choice.n>>>8
    const raw = frame.subarray(choice.n&255)
    need(section===i+1 && equal(raw,ascii(data.version)),"selector")
    const r = ctx.route(raw,4*M,100000,4*M,true)
    need(r.n===5,"input route")
    const compiled = assemble(ctx.compiler,raw,ctx.digest)
    const image = compiled.image
    const linux = ctx.writer(raw,4*M,1000000,image.length,true,undefined,image)
    need(linux.n===record.sizes[0] && ctx.digest(linux.out.subarray(0,linux.n))===record.objects[0],
         "Linux object")
    let out = linux
    if (section!==1) {
      const seed = new Uint8Array(4*M)
      seed[0] = section
      const tool = section===5 ? windows : ctx.driver
      out = tool(linux.out.subarray(0,linux.n),4*M,1000000,4*M,true,undefined,seed)
    }
    bytes = out.out.slice(0,out.n)
    const digest = ctx.digest(bytes)
    need(out.n===record.sizes[i] && digest===record.objects[i],"object "+target)
    const steps = choice.steps+r.steps+compiled.record.steps+linux.steps+(out===linux ? 0 : out.steps)
    objects.push({target,selector:choice.n,route:r.n,steps,bytes:out.n,sha256:digest})
  }
  if (selected!==undefined) return bytes
  return {path:record.path,source:record.source,objects}
}

export {direct}
