// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {chmodSync,mkdtempSync,readFileSync,rmSync,writeFileSync} from "node:fs"
import {tmpdir} from "node:os"
import {join,resolve} from "node:path"
import {spawnSync} from "node:child_process"
import {need} from "../hia_portable_platform/elf.mjs"
import {extraTools} from "../hia_u8_policy/tools.mjs"
import {lessons} from "./lessons.mjs"
import {digest,modules,names} from "./complete.mjs"

const [root,mode,builder,output,examples,toolsOut,...extra]=process.argv.slice(2)
need(root && builder && !extra.length && ["native","qemu"].includes(mode),
  "node run.mjs HEPTA_ROOT native|qemu BUILDER [NEW_GATE_FILE [EXAMPLE_OUTPUT_DIR [TOOL_OUTPUT_DIR]]]")
need(process.platform==="linux" && (mode==="qemu" || process.arch==="arm64"),"Linux ARM64 or qemu")
const pins={
  builder:"54c6f1dc152e09303f7c5bd792201782e206e0d76acf10020d2979f4d542b47a",
  platform:"7dc84ddb59c9c7461956937b71e79f6bffb9fe70d35cadc9da452d49a1af2584",
  link:"70dfa64c6d5afa877718f46cdadcc9c3e3035d620ddfadc0f47d264edd6f1634",
  writer:"502c918e1b8875582567bc58fdf651416e7166e92297326fe02e8e3a727cb89d",
  standalone:"c38cc82016c3a855105a10110bde51213b8c4cea0dc206adeb6cd533d8ced155",
  capacity:"582128ac9b868247fc716e068b22c497121915b0857120dee18731c41feab4a8",
  check:"862bd621bee66aa3eab5658ecebd9dcb55217436679419cc45def3a37d4df506",
  policy:"424aff3cc203389c183e353d05e7eb0db7924cc5dcacb797194980003457179b",
  wide:"68a09a98b72764de092dfe16893d75712ee64fdf15824a58b08068c4c1af374b",
  h201:"afca96bab2d53b29d8e272f34425dcd7d0b7a7da9ccd8208fc1ae74bcb72d2a5",
  command:"19f184cbc976851e334c823ed6246e936f520d2f868622002031d361801db277"
}

const env={PATH:"/usr/bin:/bin",LC_ALL:"C"}
const limits=["--cpu=45","--core=0","--stack=16777216",...(
  mode==="qemu" ? ["--fsize=268435456","--","/usr/bin/qemu-aarch64"] :
    ["--as=2147483648","--fsize=0","--"])]
let calls=0
function install(dir,name,bytes,expectedHash=pins[name]) {
  need(digest(bytes)===expectedHash,"tool identity "+name)
  const file=join(dir,name)
  writeFileSync(file,bytes,{flag:"wx",mode:0o500})
  chmodSync(file,0o500)
  return (input,expected=0)=>{
    need(readFileSync(file).equals(bytes),"image changed "+name)
    const r=spawnSync("/usr/bin/prlimit",[...limits,file],{
      cwd:dir,env,input,timeout:80000,killSignal:"SIGKILL",maxBuffer:4194304})
    calls++
    need(!r.error && !r.signal && r.status===expected && !r.stderr.length &&
      (expected ? !r.stdout.length : r.stdout.length>0),
      name+" call "+calls+" exit "+r.status+" expected "+expected+" "+(r.error?.code||r.signal||""))
    return r.stdout
  }
}

function boot(dir,build,lib) {
  const wide=build(lib.wide)
  const assemble=install(dir,"wide",wide)
  const h201=assemble(lib.h201),command=assemble(lib.command)
  const parse=install(dir,"h201",h201),render=install(dir,"command",command)
  const capacity=build(lib.capacity)
  const check=install(dir,"capacity",capacity)(lib.check)
  const admit=install(dir,"check",check)
  return {wide,h201,command,parse,render,check,admit,capacity,assemble}
}
// The only input executable is the small single-module seed.
// The other seven executables are materialized exclusively from stdout.
const report=readFileSync(new URL("../hia_portable_platform/results.json",import.meta.url))
need(digest(report)==="40d093ea5ea70d92702d10edd9adc4caccabdc3247f61a31af032cbcd7367811","reference report")
const reference=JSON.parse(report)
function linkPlatform(dir,build,source) {
  const compile=install(dir,"standalone",build(source.assembler))
  const generate=install(dir,"link",build(source.link))
  const write=install(dir,"writer",generate(source.writer))
  const parts=names.map(name=>{
    const part=compile(source[name])
    const ref=reference.modules[name]
    need(part.length===ref.bytes && digest(part)===ref.sha256,"intermediate "+name)
    return part
  })
  const stage=Buffer.concat(parts)
  need(stage.length===reference.image.staging,"bundle size")
  const platform=write(stage)
  need(digest(platform)===pins.platform,"linked platform")
  const policy=compile(source.policy)
  need(digest(policy)===pins.policy,"policy image")
  return {platform,policy}
}
function replay(dir) {
  const raw=Object.fromEntries(Object.entries(modules(root)).map(([k,s])=>[k,Buffer.from(s)]))
  need(Object.keys(raw).length===21 && names.length===11,"module count")
  const seed=readFileSync(builder)
  let lastSystem
  let build=install(dir,"builder",seed)
  const {platform:initial,policy}=linkPlatform(dir,build,raw)
  let lastPolicy=policy
  let system=install(dir,"platform",initial)
  let tools=boot(dir,build,raw),input=raw
  const cores={},records=[],checks=[]
  for (let round=0;round<2;round++) {
    const restored={}
    for (const [key,src] of Object.entries(input)) {
      const core=tools.parse(src)
      JSON.parse(core.toString("utf8"))
      const status=tools.admit(core)
      need(status.equals(Buffer.alloc(8)),"Core admission "+key)
      if (round===0) {
        cores[key]=core
        records.push({key,sourceBytes:src.length,source:digest(src),coreBytes:core.length,core:digest(core)})
      } else need(core.equals(cores[key]),"Core drift "+key)
      restored[key]=tools.render(core)
      need(restored[key].equals(raw[key]),"roundtrip "+key)
    }
    const stream=Buffer.concat(names.map(k=>restored[k]))
    const nextSystem=system(stream),nextBuilder=build(restored.builder)
    need(nextSystem.equals(initial) && nextBuilder.equals(seed),"generation "+round)
    const sub=mkdtempSync(join(dir,"pass-"))
    lastSystem=nextSystem
    system=install(sub,"platform",nextSystem)
    build=install(sub,"builder",nextBuilder)
    const linked=linkPlatform(sub,build,restored)
    need(linked.platform.equals(nextSystem),"standalone vs self-built platform")
    need(linked.policy.equals(policy),"policy drift")
    lastPolicy=linked.policy
    const next=boot(sub,build,restored)
    for (const key of ["wide","h201","command","check","capacity"]) need(next[key].equals(tools[key]),"successor "+key)
    checks.push({pass:round+1,restored:Object.keys(restored).length,platformSource:digest(stream),
      generated:[nextSystem,nextBuilder,next.wide,next.h201,next.command,next.capacity,next.check,lastPolicy].map(digest)})
    input=restored
    tools=next
  }
  // Rejections must be silent, including the byte after the 2 MiB input cap.
  tools.parse(Buffer.alloc(2097153,32),74)
  tools.render(Buffer.alloc(2097153,32),74)
  tools.render(cores.emit.subarray(0,-32),75)
  tools.parse(raw.emit.subarray(0,-32),75)
  need(tools.render(tools.parse(input.command)).equals(raw.command),"last successor")
  need(system(Buffer.concat(names.map(k=>input[k]))).equals(initial),"last platform")
  const rejected=tools.admit(cores.emit.subarray(0,-32))
  const refusal=rejected.readBigUInt64LE()
  need(rejected.length===8 && (refusal===0xffffffffn || refusal===0xfffffffen),"truncated Core status "+refusal)
  need(tools.admit(cores.policy).equals(Buffer.alloc(8)),"last policy admission")
  if (output) {
    writeFileSync(output,lastPolicy,{flag:"wx",mode:0o400})
    need(readFileSync(output).equals(policy),"policy readback")
  }
  const summary={format:"hia.native.roundtrip.v1",pins,records,checks,calls,refusals:5,
    admitted:43,invalidStatus:Number(refusal),policyImages:3,
    sourceBytes:records.reduce((n,r)=>n+r.sourceBytes,0),
    linkPasses:3,intermediateImages:33,coreBytes:records.reduce((n,r)=>n+r.coreBytes,0)}
  if (examples) {
    const expand=install(dir,"expand",tools.assemble(input.v2),
      "c5f75308b2779a71387e3069e304034b4582342a8d16e4ffe158779c97de1687")
    const obs=lessons(root,examples,expand,tools,system)
    obs.commands=calls-summary.calls
    const file=join(examples,"v2.json")
    writeFileSync(file,JSON.stringify(obs,null,2)+"\n",{flag:"wx",mode:0o400})
  }
  if (toolsOut) {
    // Export only tools from the last independently compared generation.
    for (const [key,bytes] of Object.entries({platform:lastSystem,h201:tools.h201,
        command:tools.command,check:tools.check})) {
      need(digest(bytes)===pins[key],"export "+key)
      const path=join(toolsOut,key)
      writeFileSync(path,bytes,{flag:"wx",mode:0o400})
      need(readFileSync(path).equals(bytes),"export readback "+key)
    }
  }
  if (toolsOut) extraTools(toolsOut,build,tools)
  return summary
}
const work=mkdtempSync(join(resolve(tmpdir()),"hia-roundtrip-"))
try {
  chmodSync(work,0o700)
  process.stdout.write(JSON.stringify(replay(work),null,2)+"\n")
} finally {
  rmSync(work,{recursive:true,force:true})
}
