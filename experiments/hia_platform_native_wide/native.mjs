// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {chmodSync,lstatSync,readFileSync,writeFileSync} from "node:fs"
import {join} from "node:path"
import {spawnSync} from "node:child_process"
import {ascii} from "../hia_portable_platform/build.mjs"
import {need,equal} from "../hia_portable_platform/elf.mjs"
import {labels} from "../hia_portable_platform/probes.mjs"
import {imageBytes,generations} from "../hia_portable_platform/schedule.mjs"
import {corpus} from "./plan.mjs"
import {inspect} from "./object.mjs"
import {list,validateImage} from "./audit.mjs"

const M = 1048576

function replay(set,load,seed,dir,save) {
  const {digest}=set
  const file = g=>join(dir,"g"+g)
  function read(path) {
    const stat = lstatSync(path)
    need(stat.isFile() && stat.size===imageBytes,"regular compiler image")
    const b = readFileSync(path)
    validateImage(b,digest)
    return b
  }
  function run(g,input,tag,rc=0) {
    need(input.length>0 && input.length<=4*M,"wire limit")
    const bytes = read(file(g))
    const result = spawnSync("/usr/bin/prlimit",["--cpu=20","--as=2147483648","--stack=8388608",
      "--core=0","--fsize=0","--",file(g)],{input,cwd:dir,maxBuffer:4*M,timeout:12000,
      killSignal:"SIGKILL",env:{PATH:"/usr/bin:/bin",LC_ALL:"C"}})
    need(!result.error && !result.signal && result.status===rc && result.stderr.length===0 &&
         (rc===0 ? result.stdout.length>0 : result.stdout.length===0),
         "g"+g+" "+tag+" status="+result.status+" "+(result.error?.code||result.signal||""))
    return {bytes,output:result.stdout,status:result.status}
  }
  const original = read(seed)
  for (let g=0;g<generations;g++) {
    const elf = g ? run(g-1,set.stream,"bootstrap").output : original
    validateImage(elf,digest)
    need(elf.equals(original),"generation "+g)
    writeFileSync(file(g),elf,{flag:"wx",mode:0o500})
    chmodSync(file(g),0o500)
    const targets = run(g,ascii("targets\n"),"targets").output
    need(equal(targets,list),"target names")
    const refusals = [set.bad,set.wrong].map(input=>{
      const {output,status}=run(g,input,"malformed bootstrap",75)
      return {request:digest(input),status,output:output.length}
    })
    save({generation:g,compiler:digest(elf),bytes:elf.length,rebuilt:g>0,
      stream:g?digest(set.stream):null,targetList:digest(targets),refusals})
  }

  // Compare all generations for one request before moving on. Memory does
  // not grow with the total number of bytes in the native object corpus.
  const rows = [...set.entries,...set.roles]
  for (const [i,row] of rows.entries()) {
    const raw = row.raw??load(row.path)
    const frames = corpus(row,raw,digest)
    const outputs = []
    let shape
    for (const [j,input] of frames.entries()) {
      let originalObject, text, codeBytes, matched=0, inPlace=0
      const images = []
      for (let g=0;g<generations;g++) {
        const tag = String(row.id)+"/"+labels[j]
        const {output,bytes} = run(g,input,tag)
        const got=inspect(output,j,row,digest)
        if (!shape) shape=got.shape
        need(shape===got.shape,"symbols "+tag)
        if (!g) {
          originalObject=output
          text=digest(got.code)
          codeBytes=got.code.length
        } else {
          need(output.equals(originalObject),"byte comparison "+tag)
          matched++
        }
        if (row.code && j===0) {
          const slice=bytes.subarray(row.start,row.start+row.code_bytes)
          need(slice.equals(got.code) && text===row.code,"bootstrap code "+tag)
          inPlace++
        }
        images.push(digest(output))
      }
      const item={target:labels[j],request:digest(input),wire:input.length,
        bytes:originalObject.length,images,matched,text,codeBytes,
        symbols:row.symbols,exports:row.exports,shape}
      if (inPlace) Object.assign(item,{start:row.start,inPlace})
      outputs.push(item)
    }
    save({id:row.id,path:row.path,source:digest(raw),input:raw.length,outputs})
    if ((i+1)%25===0 || i+1===rows.length) console.error("verified",i+1,"/",rows.length)
  }
  for (let g=0;g<generations;g++) read(file(g))
}

export {replay}
