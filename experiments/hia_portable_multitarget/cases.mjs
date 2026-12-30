// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
function runtimeFixtures() {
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

// The eleven qualification cases in Hepta/tools/qualify_hia_macos_arm64_scalar.py.
function fixtures() {
  const cases=[]
  for (const width of [8,32,64]) {
    const max=(1n<<BigInt(width))-1n
    const ops=[["maximum","const",max.toString()],["added","add","p0","maximum"],
      ["three","const",3],["multiplied","mul","added","three"],
      ["one","const",1],["subtracted","sub","multiplied","one"]]
    for (const result of ["added","multiplied","subtracted"]) {
      cases.push({name:"hia_portable_u"+width+"_"+result,width,params:["p0"],ops,result})
    }
  }
  const params=["p0","p1","p2","p3","p4","p5"]
  const ops=[["factor","const",17]]
  for (let i=1;i<=5;i++) {
    ops.push(["m"+i,"mul",i===1 ? "p0":"a"+(i-1),"factor"],["a"+i,"add","m"+i,"p"+i])
  }
  cases.push({name:"hia_portable_six_u64",width:64,params,ops,result:"a5"})
  cases.push({name:"hia_portable_constant_u64",width:64,params:[],
    ops:[["constant","const",0xfedcba9876543210n.toString()]],result:"constant"})
  return cases.concat(runtimeFixtures())
}

// Independent Mach-O oracle. Construct the complete object from the fixture
// and independent scalar model only. No production output enters this function.
function apple(name,code,target) {
  const mac=target==="arm64-apple-macos13"
  if (!mac && target!=="arm64-apple-ios16.0") throw new Error("platform")
  const text=320, n=code.length, sym=Math.ceil((text+n)/8)*8
  const names="\0_"+name+"\0"
  const bytes=new Uint8Array(sym+16+names.length), view=new DataView(bytes.buffer)
  const words=(at,...values)=>values.forEach((n,i)=>view.setUint32(at+4*i,n,true))
  const put=(at,s)=>bytes.set(Array.from(s,c=>c.charCodeAt(0)),at)
  words(0,0xfeedfacf,0x0100000c,0,1,4,280)
  words(32,25,152)
  words(64,n,0,text,0,n,0,7,7,1)
  put(104,"__text")
  put(120,"__TEXT")
  words(144,n,0,text,4,sym,0,0x80000400)
  words(184,50,24,mac?1:2,(mac?13:16)<<16)
  words(208,2,24,sym,1,sym+16,names.length)
  words(232,11,80,0,0,0,1,1)
  bytes.set(code,text)
  words(sym,1,0x10f)
  put(sym+16,names)
  return bytes
}

export {fixtures,render,apple}
