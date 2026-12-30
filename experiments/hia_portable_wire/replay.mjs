// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
const need = (ok,label) => { if (!ok) throw Error(label) }
const equal = (x,y) => x.length===y.length && x.every((v,i)=>v===y[i])
const utf8 = s => {
  const b = []
  for (const ch of s) {
    const v = ch.codePointAt(0)
    if (v<128) b.push(v)
    else if (v<2048) b.push(192|(v>>6),128|(v&63))
    else if (v<65536) b.push(224|(v>>12),128|((v>>6)&63),128|(v&63))
    else b.push(240|(v>>18),128|((v>>12)&63),128|((v>>6)&63),128|(v&63))
  }
  return Uint8Array.from(b)
}
const sortGraph = v => Array.isArray(v) ? v.map(sortGraph) :
  (v && typeof v==="object") ?
    Object.fromEntries(Object.keys(v).sort().map(k=>[k,sortGraph(v[k])])) : v

function snapshots(step,request) {
  const initial = new Uint8Array(270).fill(90)
  const x = initial.subarray(5,261)
  const f = step(request,256,3000000,256,true,x,x)
  need(initial.every(b=>b===90) && f.work.every(b=>b===90) &&
       f.out.slice(f.n).every(b=>b===90) && f.n>32 && f.n<256,"seed isolation")
  const ordinary = step(request,256,3000000,256,true)
  const compact = step(request)
  need(ordinary.n===f.n && ordinary.steps===f.steps && ordinary.out.slice(f.n).every(b=>!b) &&
       equal(ordinary.out.slice(0,f.n),f.out.slice(0,f.n)) && !compact.rejected &&
       equal(compact.bytes,f.out.slice(0,f.n)) && compact.steps===f.steps,"legacy calls")
  const left = step(request,256,3000000,256,true,x)
  const right = step(request,256,3000000,256,true,undefined,x)
  need(equal(left.out,f.out) && equal(left.work,ordinary.work) &&
       equal(right.out,ordinary.out) && equal(right.work,f.work),"separate snapshots")
  const invalid = [
    [false,x,x,"snapshots require full mode"],
    [true,x.subarray(1),x,"output snapshot"],
    [true,x,initial,"workspace snapshot"],
    [true,new Uint16Array(256),x,"output snapshot"],
    [true,x,null,"workspace snapshot"]
  ]
  for (const [full,a,b,why] of invalid) {
    let rejected = false
    try { step(request,256,3000000,256,full,a,b) } catch (error) {
      rejected = error instanceof TypeError && error.message===why
    }
    need(rejected,why)
  }
  return {legacy:true,alias_isolated:true,either_seed:true,refusals:invalid.length}
}

function replay(tools,encodeHiaJson,layout,templates,scalarPipeline,reference,checkNative) {
  let continuation
  const observe = (...args) => {
    if (!continuation && args[0].length===56) continuation = args
    return tools.wire(...args)
  }
  const report = {generated_code_executed:false,wire:[],elf:[],packages:[],refusals:{}}
  const wire = (test,doc,budget,ascii,sort,code,calls,expected) => {
    const result = encodeHiaJson(observe,doc,budget,ascii,sort)
    const {n,bytes,steps,trace} = result
    need(n===code && result.calls===calls && trace.length+1===calls,"status "+test)
    need(n===2 ? equal(bytes,utf8(expected)) : bytes.length===0,"JSON "+test)
    if (checkNative && n===2) checkNative(test,bytes)
    report.wire.push({test,n,calls,steps,length:bytes.length})
    return bytes
  }
  const graph = {z:-12345678901234567890n,a:"算术\n🔧",x:[true,false,null]}
  const cycle = []
  cycle.push(cycle)
  wire("utf8",graph,256,false,false,2,49,
       '{"z":-12345678901234567890,"a":"算术\\n🔧","x":[true,false,null]}')
  wire("ascii-sort",graph,256,true,true,2,58,
       '{"a":"\\u7b97\\u672f\\n\\ud83d\\udd27","x":[true,false,null],"z":-12345678901234567890}')
  wire("duplicate",new Map([["1",42],[1,43]]),128,false,false,107,12)
  wire("recursive",cycle,128,false,false,104,4)
  wire("size","x".repeat(9),10,false,false,108,2)
  wire("envelope",["abc","def"],12,false,false,116,15)
  // Repeat a real response packet with missing state or the wrong sequence.
  const wrong = continuation[0].slice()
  wrong[8] ^= 1
  const failures = [tools.wire(...continuation.slice(0,5)).n,
                    tools.wire(wrong,...continuation.slice(1)).n]
  need(failures.every(code=>code===199),"continuation refusal")
  report.resume_refusals = {missing_state:failures[0],wrong_sequence:failures[1]}
  const pipeline = scalarPipeline(tools)
  let prior
  for (const k of [37,73]) {
    const source = ["hia-asm.v1 hepta.hia.program.v8 demo","exports(f0)",
      "fn f0() -> (u64) effects() entry(b0)","block b0()",
      '  v1:u64 = const() {"value":'+k+'}',"  ret(v1)","end",""].join("\n")
    const original = pipeline.assemble(source,"f0")
    const graph = JSON.parse(String.fromCharCode(...original.core))
    const sorted = wire("Core-"+k,graph,512,false,true,2,358,JSON.stringify(sortGraph(graph)))
    need(!equal(sorted,original.core),"changed serialization")
    const checked = pipeline.fromCore(sorted,"f0")
    const wanted = reference({width:64,name:"f0",params:[],ops:[["v1","const",k]],result:"v1"})
    for (const key of ["packet","code","bytes"])
      need(equal(checked[key],original[key]) && equal(checked[key],wanted[key]),"scalar "+key)
    need(checked.frame===wanted.frame && (!prior || !equal(prior,checked.bytes)),"new literal")
    prior = checked.bytes
    report.elf.push({k,target:checked.target,code:checked.code.length,bytes:checked.bytes.length})
  }
  const {frameInput,frameModel,packageModel} = layout
  const a = Uint8Array.of(37,3,7), b = Uint8Array.of(73,8,2,0,255,4)
  report.snapshots = snapshots(tools.frame,frameInput(1,a,b))
  let request,packet
  const invoke = (step,raw,cap=16384) => step(raw,cap,3000000,4096,true)
  for (const [left,right] of [[a,b],[b,a]]) {
    for (const mode of [0,1,2]) {
      request = frameInput(mode,left,right)
      const f = invoke(tools.frame,request)
      packet = f.out.slice(0,f.n)
      need(f.n===packet.length && equal(packet,frameModel(mode,left,right)),"frame")
      const o = invoke(tools.pack,packet)
      const expected = packageModel(templates,mode,left,right)
      need(o.n===expected.length && equal(expected,o.out.slice(0,o.n)),"full package")
      report.packages.push({left:left.length,right:right.length,mode,frame:f.n,bytes:o.n,steps:f.steps+o.steps})
    }
  }
  function reject(test,step,raw,cap,n) {
    need(invoke(step,raw,cap).n===n,test)
    report.refusals[test] = n
  }
  reject("bad-mode",tools.frame,frameInput(3,a,b),16384,0xffffffff)
  reject("empty",tools.frame,frameInput(1,a,new Uint8Array()),16384,0xffffffff)
  reject("frame-capacity",tools.frame,request,packet.length-1,0xfffffffe)
  reject("truncated",tools.pack,packet.slice(0,-1),16384,0xffffffff)
  reject("pack-capacity",tools.pack,packet,512,0xfffffffe)
  const broken = packet.slice()
  broken[0] ^= 1
  reject("bad-magic",tools.pack,broken,16384,0xffffffff)
  report.wire_calls = report.wire.reduce((n,r)=>n+r.calls,0)
  report.wire_steps = report.wire.reduce((n,r)=>n+r.steps,0)
  need(report.wire_calls===856,"wire total")
  return report
}

export {replay}
