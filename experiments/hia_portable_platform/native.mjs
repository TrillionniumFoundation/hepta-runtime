// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {chmodSync,lstatSync,mkdtempSync,readFileSync,rmSync,writeFileSync} from "node:fs"
import {join,resolve} from "node:path"
import {tmpdir} from "node:os"
import {spawnSync} from "node:child_process"
import {createHash} from "node:crypto"
import {threeBufferProgram} from "../hia_arm64_portable/portable.mjs"
import {context,ascii} from "./build.mjs"
import {equal,need} from "./elf.mjs"
import {labels,probeSet} from "./probes.mjs"
import {fixtures,request,compare,image,imageBytes,generations,streamHash} from "./schedule.mjs"

const [root,seed,...more] = process.argv.slice(2)
need(root && seed && !more.length,"node native.mjs HEPTA_ROOT G0 | HEPTA_ROOT --prepare")
const prepare = seed==="--prepare"
if (!prepare) need(process.platform==="linux" && process.arch==="arm64","Linux ARM64 required")
const digest = b=>createHash("sha256").update(b).digest("hex")
const pinned = (name,key)=>{
  const raw = readFileSync(new URL(name,import.meta.url))
  need(digest(raw)===key,"reference "+name)
  return JSON.parse(raw)
}
const refs = pinned("inputs.json","3a57143cb47b50442187a972d8fab3cb80c72059702c46c49dcc73b0e5e40ea2")
const reference = pinned("native-inputs.json","045469d6333fd1279f0080ce238bdbf211034b152564d3d20206955c12a3d911")
const data = {}
for (const [key,[path,,n,hash]] of Object.entries(refs.inputs)) {
  const b = readFileSync(resolve(root,path))
  need(b.length===n && digest(b)===hash,"input "+key)
  data[key] = b.toString("utf8")
}
const input = fixtures(data,reference,path=>readFileSync(resolve(root,path)),digest)

function validImage(bytes) {
  need(bytes.length===imageBytes && digest(bytes)===image,"compiler identity")
}
function loadImage(path) {
  const info = lstatSync(path)
  need(info.isFile() && info.size===imageBytes,"regular compiler image")
  const bytes = readFileSync(path)
  validImage(bytes)
  return bytes
}

// Each generated compiler is checked against the fixed full image before
// installation and again before every invocation. No tested object is run.
function native(seedBytes,dir) {
  const tools = [], known = new Map(), unique = new Set()
  let current = seedBytes, total = 0, overlap = 0, launches = 0
  const env = {PATH:"/usr/bin:/bin",LC_ALL:"C"}
  for (let g=0;g<generations;g++) {
    validImage(current)
    need(equal(current,seedBytes),"generation mismatch")
    const file = join(dir,"g"+g)
    writeFileSync(file,current,{flag:"wx",mode:0o500})
    chmodSync(file,0o500)
    const run = (raw,rc=0)=>{
      loadImage(file)
      need(raw.length>0 && raw.length<=4194304,"request bound")
      const r = spawnSync("/usr/bin/prlimit",["--cpu=20","--as=2147483648","--stack=8388608",
        "--core=0","--fsize=0","--",file],{
        cwd:dir,env,input:raw,timeout:12000,killSignal:"SIGKILL",maxBuffer:4194304
      })
      launches++
      need(!r.error && !r.signal && r.status===rc && r.stderr.length===0 &&
           (rc===0 ? r.stdout.length>0 : r.stdout.length===0),
           "g"+g+" invocation "+launches+" exit "+r.status+" "+(r.error?.code||r.signal||""))
      return r.stdout
    }
    need(equal(run(ascii("targets\n")),ascii(labels.join("\n")+"\n")),"platform list")
    const transcript = createHash("sha256")
    let objects = 0, matches = 0
    for (const entry of input.schedule[g]) {
      for (const [i,target] of labels.entries()) {
        const raw = request(target,entry.raw)
        const output = run(raw)
        matches += compare(known,entry,i,output,digest)
        unique.add(digest(output))
        transcript.update(digest(raw)).update(digest(output))
        objects++
      }
    }
    need(objects===95 && matches===(g===0 ? 0 : 90),"checks per generation")
    total += objects
    overlap += matches
    run(input.bad,75)
    run(input.wrong,75)
    const record = {generation:g,sha256:digest(current),objects,cross_checks:matches,
      fresh:input.schedule[g].at(-1).name,expected_refusals:2,transcript:transcript.digest("hex")}
    if (g+1<generations) {
      // Pass exactly the tool's previous stdout as the next executable.
      const next = run(input.stream)
      validImage(next)
      need(equal(next,current),"new generation")
      record.successor = digest(next)
      current = next
    }
    loadImage(file)
    tools.push(record)
  }
  need(total===475 && overlap===360 && unique.size===input.objects &&
       launches===494 && known.size===115,"totals")
  return {host:"linux-arm64",stream:streamHash,compilers:tools,rebuilds:4,launches,
    inputs:23,objects:total,distinct_objects:unique.size,byte_comparisons:overlap,
    tested_objects_executed:false}
}

if (prepare) {
  const samples = probeSet(context(data,threeBufferProgram,digest),data,threeBufferProgram)
  need(JSON.stringify(samples)===JSON.stringify(reference),"portable probe receipts")
  process.stdout.write(JSON.stringify(samples,null,2)+"\n")
} else {
  const bytes = loadImage(seed)
  const dir = mkdtempSync(join(resolve(tmpdir()),"hia-native-replay-"))
  try {
    chmodSync(dir,0o700)
    const receipt = native(bytes,dir)
    process.stdout.write(JSON.stringify(receipt,null,2)+"\n")
  } finally {
    rmSync(dir,{recursive:true,force:true})
  }
}
