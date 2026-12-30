// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
function fixtures() {
  const cases = []
  const add = (width,name,params,ops,result,visible=false) =>
    cases.push({width,name,params,ops,result,visible})
  for (const [width,op,k] of [[8,"add",97],[32,"sub",65537],[64,"mul","18446744073709551615"]])
    add(width,"hia_portable_u"+width+"_"+op,["x"],[["k","const",k],["y",op,"x","k"]],"y")
  add(64,"just42",[],[["value","const",42]],"value")
  add(32,"combine",["left","right"],[["factor","const",65537],["part","mul","left","factor"],
                                     ["y","add","part","right"]],"y",true)
  add(32,"six",["x","y","z","u","v","a"],[["b","mul","x","a"]],"b")
  add(8,"identity",["n"],[],"n")
  add(64,"hi",[],[["w","const","18446744073709551615"]],"w")
  add(32,"many",["v"],chain(16),"var15")
  return cases
}

function chain(n) {
  const ops = [["var0","const",4]]
  while (ops.length < n) ops.push(["var"+ops.length,"add","var"+(ops.length-1),"v"])
  return ops
}

function render(spec,version) {
  const {width,name,params,ops,result,visible} = spec
  const typed = params.map(n => n+":u"+width).join(",")
  const rows = ["hia-asm.v"+version+" hepta.hia.program.v8 sample"]
  if (visible) rows.push("exports("+name+")")
  rows.push("fn "+name+"("+typed+") -> (u"+width+") effects() entry(e)",
            "block e("+(version === 1 ? typed : "*")+")")
  for (const [id,op,x,y] of ops) {
    const right = op === "const" ? (version === 1 ? 'const() {"value":'+x+'}' : "const "+x)
      : "int."+op+".wrap("+x+","+y+")"
    rows.push("  "+id+":u"+width+" = "+right)
  }
  return rows.concat("  ret("+result+")","end","").join("\n")
}

function replay(data,tools,scalarPipeline,reference,digest) {
  const need = (ok,why) => { if (!ok) throw new Error(why) }
  const equal = (a,b) => a.length === b.length && a.every((v,i) => v === b[i])
  const pipeline = scalarPipeline(tools)
  const cases = fixtures(), history = data.prior
  const out = {target:"aarch64-linux-android",stages:[201,198,197,196],generated_code_executed:false,
    accepted:0,object_bytes:0,history:0,examples:[],refusals:{}}
  let good
  for (const spec of cases) {
    const {name,width} = spec
    const model = reference(spec)
    const v2 = render(spec,2)
    const a = pipeline.assemble(render(spec,1),name), b = pipeline.assemble(v2,name)
    for (const p of [a,b]) {
      need(p.target === out.target && p.name === name && p.frame === model.frame,"identity")
      for (const key of ["packet","code","bytes"])
        need(equal(p[key],model[key]),key+" mismatch "+name)
      out.accepted++
      out.object_bytes += p.bytes.length
    }
    need(equal(a.core,b.core),"frontend variants")
    const past = history.scalars.find(s => s.name === name)
    if (past) {
      const lengths = [[v2.length,b.core.length],[b.core.length,b.packet.length],
                       [b.packet.length,0],[64+name.length+b.code.length,0]]
      for (const [j,n] of out.stages.entries()) {
        const r = history.records[n].runs.find(r => r.test === name)
        need(r && !r.negative && r.input_bytes === lengths[j][0] && r.status === lengths[j][1],"stored profile")
      }
      if (digest) {
        need(past.source === digest(v2),"historical source")
        for (const [key,value] of Object.entries({core:b.core,packet:b.packet,code:b.code,object:b.wrapped}))
          need(past.stages[key] === digest(value),"historical "+key)
      }
      out.history++
    }
    out.examples.push({name,width,parameters:spec.params.length,operations:spec.ops.length,
      core:b.core.length,packet:b.packet.length,code:b.code.length,frame:b.frame,object:b.bytes.length,
      v1_frontend:a.steps.frontend,v2_steps:b.steps})
    if (!good) good = b
  }
  need(out.history === 3,"historical set")
  const base = render(cases[0],2), label = cases[0].name
  function reject(test,where,code,fn) {
    let seen = false
    try { fn() } catch (e) {
      need(e.stage === where && e.status === code,test+" unexpected "+e.message)
      seen = true
    }
    need(seen,test+" accepted")
    out.refusals[test] = {stage:where,code:code === undefined ? null : code}
  }
  const edit = (src,selected=label) => () => pipeline.assemble(src,selected)
  reject("syntax","frontend",0xffffffff,edit(base.replace("const 97","oops 97")))
  reject("constant-u8","packet",0xfffffffb,edit(base.replace("97","256")))
  reject("constant-u64","packet",0xfffffffb,
    edit(render(cases[2],2).replace("18446744073709551615","18446744073709551616"),cases[2].name))
  reject("effects","packet",0xfffffffb,edit(base.replace("effects()","effects(read)")))
  reject("private","packet",0xfffffffb,edit(base.replace("\nfn ","\nexports()\nfn ")))
  reject("unknown-value","lower",0xfffffffd,edit(base.replace("x,k","x,q")))
  reject("width","lower",0xfffffffd,edit(base.replace("k:u8","k:u32")))
  reject("duplicate","lower",0xfffffffd,edit(base.replace(" y:u8"," k:u8").replace("ret(y)","ret(k)")))
  reject("return","lower",0xfffffffd,edit(base.replace("ret(y)","ret(z)")))
  reject("symbol","symbol",undefined,edit(base,"different"))
  reject("reserved","profile",undefined,edit(base.replace(label,"main"),"main"))
  reject("too-long","source-size",undefined,edit("x".repeat(8193)))
  reject("core-json","packet",0xffffffff,() => pipeline.fromCore(Uint8Array.of(123),label))
  need(tools.lower(good.packet.slice(0,-1),2480,3000000,8,true).n === 0xfffffffd,"short packet")
  need(tools.write(new Uint8Array(64),4104,3000000,8,true).n === 0xfffffffd,"object tag")
  out.raw_controls = ["short-packet","object-tag"]
  let limited = false
  try {
    pipeline.assemble(render({...cases[8],ops:chain(32),result:"var31"},2),"many")
  } catch (e) {
    if (!(e instanceof TypeError) || e.message !== "step limit") throw e
    limited = true
  }
  need(limited,"expected bounded interpreter")
  out.limit = {operations:32,step_limit:3000000,rejected:true}
  return out
}

export {replay}
