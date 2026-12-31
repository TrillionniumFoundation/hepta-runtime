// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {chmodSync,lstatSync,readFileSync,writeFileSync} from "node:fs"
import {join} from "node:path"
import {spawnSync} from "node:child_process"
import {need} from "../hia_portable_platform/elf.mjs"
import {labels} from "../hia_portable_platform/probes.mjs"
import {image,imageBytes,generations,request} from "../hia_portable_platform/schedule.mjs"
import {section} from "../hia_platform_native_wide/modules.mjs"
import {joinHash} from "./bootstrap.mjs"

function nativeJoins(ctx,dir,joinImage) {
  const {tool,set:{digest},joiner}=ctx
  const composer=join(dir,"composer")
  need(joinImage.length===65536 && digest(joinImage)===joinHash,"fixed join executable")
  writeFileSync(composer,joinImage,{flag:"wx",mode:0o500})
  chmodSync(composer,0o500)
  const receipts=[]
  for (let generation=0;generation<generations;generation++) {
    const compiler=join(dir,"g"+generation)
    function run(path,input,rc=0,origin) {
      const toolRun=path===composer
      const program=toolRun?joinHash:image
      const file=lstatSync(path)
      need(input.length>0 && input.length<=1048576 && (toolRun || path===compiler) &&
           file.isFile() && file.size===(toolRun?65536:imageBytes) &&
           digest(readFileSync(path))===program,"tool identity")
      const result=spawnSync("/usr/bin/prlimit",["--cpu=20","--as=2147483648","--stack=8388608",
        "--core=0","--fsize=0","--",path],{cwd:dir,input,maxBuffer:1048576,timeout:12000,
        killSignal:"SIGKILL",env:{PATH:"/usr/bin:/bin",LC_ALL:"C"}})
      const {status,stdout,stderr}=result
      need(!result.error && !result.signal && status===rc && stderr.length===0 &&
           (rc===0 ? stdout.length>0 : stdout.length===0),
           "join g"+generation+" #"+receipts.length+" status="+status+" "+(result.error?.code||result.signal||""))
      receipts.push({generation,program,wire:digest(input),status,output:digest(stdout),bytes:stdout.length,origin})
      return stdout
    }
    const obj=run(compiler,request(labels[0],tool.raw))
    need(digest(obj)===tool.objects[0],"joiner Linux object")
    const body=section(obj)
    need(body.equals(joinImage.subarray(8192,8192+joiner.original.body_bytes)),"executable join code")
    Object.assign(receipts.at(-1),{body:digest(body),bodyBytes:body.length})
    for (const group of ctx.groups) {
      const composed=run(composer,group.payload)
      need(composed.equals(group.complete),"complete source "+group.whole)
      if (generation===0) {
        need(run(composer,group.extended).equals(group.variant),"additional component")
        for (const input of group.invalid) run(composer,input,75)
      }
      for (const [j,label] of labels.entries()) {
        run(compiler,request(label,group.prefix),75)
        const original=run(compiler,request(label,group.complete),0,"original")
        const other=run(compiler,request(label,composed),0,"composed")
        need(original.equals(other) && original.length===group.row.sizes[j] &&
             digest(original)===group.row.objects[j],"object pair "+group.whole+" "+label)
      }
    }
  }
  return receipts
}

export {nativeJoins}
