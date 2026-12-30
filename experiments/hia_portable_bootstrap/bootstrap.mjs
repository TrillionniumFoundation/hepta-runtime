// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Interpret fixed HIA tools as source, never as the produced executable.
const M = 1048576
const cliImage = "eee46716f782ce94cf82179086a08351993fd23132c56c1a587801ed6d36ce2f"
const coldImage = "4cc3ed67ead7396869c26fe863e37a59b45d28d955d5ad6df04bf646bc507d0f"
const changedImage = "0ac381ee4c8b88c216c28915679f1cc871e97929b9e106f9133b4fa7c04eb774"
function need(ok,why) {
  if (!ok) throw Error(why)
}

function request(input,mode) {
  const bytes = new Uint8Array(input.length+40)
  bytes.set([72,73,65,54,52,67,70,49]) // HIA64CF1
  const view = new DataView(bytes.buffer)
  view.setBigUint64(8,BigInt(mode),true)
  view.setBigUint64(32,BigInt(input.length),true)
  bytes.set(input,40)
  return bytes
}

function selfImage(key,tool,input,digest) {
  const {n,out,steps} = tool(input,M,30000000,M,true)
  const report = {bytes:n,steps,sha256:digest(out.subarray(0,n))}
  need(n===327680 && report.sha256===key,"compiler image "+report.sha256)
  const v = new DataView(out.buffer)
  need(v.getUint32(0,true)===0x464c457f && v.getUint16(16,true)===2 &&
       v.getUint16(18,true)===183 && v.getBigUint64(24,true)===0x4000f0n,"A64 executable")
  return {report,bytes:out.slice(0,n)}
}

function selfTest(data,compile,ascii,digest) {
  const cli = compile(data.cli), cold = compile(data.cold)
  const raw = ascii(data.cli), packet = request(ascii(data.cold),0)
  const a = selfImage(cliImage,cli,raw,digest)
  const b = selfImage(coldImage,cold,packet,digest)
  need(a.report.steps===19769062 && b.report.steps===22651017,"reference step counts")
  // A single legacy encoding literal changes MOV x9,x0 to ADD x9,x0,#0.
  // Interpret only the fixed edited compiler source, never its output.
  const old = 'v148:u64 = const() {"value":2852127721}'
  need(data.cold.split(old).length===2,"single literal")
  const edited = data.cold.replace(old,old.replace("2852127721","2432696329"))
  const changed = compile(edited)
  const c = selfImage(changedImage,changed,request(ascii(edited),0),digest)
  const mismatches = c.bytes.reduce((n,x,i)=>n+Number(x!==b.bytes[i]),0)
  need(mismatches>0,"source-sensitive output")
  const refusal = (name,result,want) => {
    need(result.n===want,name)
    return {n:result.n,steps:result.steps}
  }
  const bad = packet.slice()
  bad[16] = 1
  const negative = {
    header:refusal("header",cold(bad,M,10000,M,true),0xffffffff),
    short:refusal("short",cold(packet.subarray(0,-1),M,10000,M,true),0xffffffff),
    cliCapacity:refusal("capacity",cli(raw,M-1,10000,M,true),0xfffffffe)
  }
  return {cli:a.report,cold:b.report,edited:c.report,changed_bytes:mismatches,negative}
}

function compilerImage(label,data,compile,ascii,digest) {
  if (label==="cli") return selfImage(cliImage,compile(data.cli),ascii(data.cli),digest).bytes
  if (label==="cold") return selfImage(coldImage,compile(data.cold),request(ascii(data.cold),0),digest).bytes
  throw Error("fixed compiler name required")
}

export {selfTest,compilerImage}
