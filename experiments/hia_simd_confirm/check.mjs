// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Optional second HIA implementation of the receipt check. No program images executed.
import {readFileSync} from "node:fs"
import {createHash} from "node:crypto"
import {resolve} from "node:path"
import {threeBufferProgram} from "../hia_arm64_portable/portable.mjs"

const [dir,...rest]=process.argv.slice(2)
if(!dir || rest.length) throw Error("node check.mjs DECODED")
const local=k=>readFileSync(new URL(k,import.meta.url),"utf8")
const sha=b=>createHash("sha256").update(b).digest("hex")
const need=t=>{if(!t)throw Error("HIA order evidence")}
const prior=local("../hia_simd_context/select.hepta.inc")
need(sha(prior)==="755dbcf7e5ce1310dc3c07cc8d42333a0f56b4c60bd9d8441a6b9621efa2397a")
const fs=prior.split("fn f4(")[0].split(/(?=^fn f[0-9]+\()/m)
for(const [i,a,b] of JSON.parse(local("selector.json"))) {
  need(fs[i+1].split(a).length===2)
  fs[i+1]=fs[i+1].replace(a,b)
}
const src=fs.join("")+local("hold.hepta.inc")
need(sha(src)==="a6d6accf19a24873cd5e34fbe5a7b9e06a49946c7b4541275743039e7679dfdd")
const run=threeBufferProgram(src)
for(const [stage,digest] of [["train","ff641b9074e5e7ebcb6816ad1c62e0967a74cca5994b5bfb2627f90bfb5736a3"],
                            ["hold","166d73e19ae9b9338e5361792415367b3dbf04490e1ceedead927e24d24fefea"]]) {
  const choices=JSON.parse(local(stage+".json")).choices
  const bytes=[]
  need(Object.keys(choices).length===18)
  for(const key of Object.keys(choices).sort()) {
    need(/^(edges|ramp)\/c[1-9]$/.test(key))
    const path=resolve(dir,stage+"-"+key.replace("/","-"))
    const input=new Uint8Array(readFileSync(path+".in")),want=new Uint8Array(readFileSync(path+".out"))
    need(sha(input)===choices[key].frame && sha(want)===choices[key].receipt)
    const actual=run(input,1024,250000,4096,true)
    need(actual.n===want.length && want.every((v,i)=>v===actual.out[i]))
    const lengths=new Uint8Array(8),header=new DataView(lengths.buffer)
    header.setUint32(0,input.length,true)
    header.setUint32(4,want.length,true)
    bytes.push(...lengths,...input,...want)
  }
  need(sha(Uint8Array.from(bytes))===digest)
  console.log(stage,digest)
}
