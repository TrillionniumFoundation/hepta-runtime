// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Interpret only the fixed SDK method. Never load an object as code.
const hex=b=>Array.from(b,x=>x.toString(16).padStart(2,"0")).join("")
const asBytes=s=>Uint8Array.from(s.match(/../g)||[],h=>parseInt(h,16))
function need(ok,reason) {
  if (!ok) throw new Error(reason)
}

function request(data,limits,digest) {
  need(data && Object.keys(data).sort().join(",")==="input_hex,mask,output_hex,seed","arguments")
  for (const k of ["input","output"]) {
    const text=data[k+"_hex"]
    need(typeof text==="string" && text.length<=limits[k+"_bytes"]*2 &&
      /^(?:[0-9a-f]{2})*$/.test(text),"buffer")
  }
  const {seed,mask}=data
  for (const n of [seed,mask]) need(Number.isInteger(n) && n>=0 && n<=0xffffffff,"u32")
  const src=asBytes(data.input_hex), dst=asBytes(data.output_hex)
  const frame=new Uint8Array(12+src.length+dst.length), view=new DataView(frame.buffer)
  view.setUint16(0,src.length,true)
  view.setUint16(2,dst.length,true)
  view.setUint32(4,mask,true)
  view.setUint32(8,seed,true)
  frame.set(src,12)
  frame.set(dst,12+src.length)
  return {src,dst,seed,mask,frame_sha256:digest(frame)}
}

function method(core,digest) {
  need(digest(core)==="bf0faade12c5106e34cf50a3e8af3f19d233fbc3da22b5bda86c31bfe0b58f8c","only SDK Core")
  const fn=JSON.parse(String.fromCharCode(...core)).functions[0]
  const blocks=new Map(fn.blocks.map(b=>[b.id,b]))
  const width={usize:64,u8:8,u32:32}
  function run(args) {
    const output=args[1]
    let id=fn.entry
    for (let steps=0;steps<520;steps++) {
      const b=blocks.get(id)
      const env=new Map(b.params.map((p,i)=>[p.name,args[i]]))
      const read=x=>{need(env.has(x),"SSA");return env.get(x)}
      for (const ins of b.ops) {
        const [x,y,z]=ins.args.map(read), dest=ins.out[0], bits=width[dest?.type]
        let value
        switch (ins.op) {
          case "buffer.len": value=BigInt(x.length); break
          case "compare.le": value=x<=y; break
          case "compare.lt": value=x<y; break
          case "select": value=x?y:z; break
          case "int.cast": value=BigInt.asUintN(bits,x); break
          case "const": value=BigInt(ins.attrs.value); break
          case "bit.xor": value=x^y; break
          case "int.add.wrap": value=BigInt.asUintN(bits,x+y); break
          case "int.add.checked":
            value=x+y
            need(value===BigInt.asUintN(bits,value),"checked overflow")
            break
          case "buffer.load":
            need(y>=0n && y<BigInt(x.length),"load")
            value=BigInt(x[Number(y)])
            break
          case "buffer.store":
            need(x===output && y>=0n && y<BigInt(output.length),"store")
            output[Number(y)]=Number(z)
            break
          default: throw new Error("Core operation")
        }
        if (dest) env.set(dest.name,value)
      }
      let edge=b.term
      if (edge.op==="ret") return Number(read(edge.values[0]))
      if (edge.op==="branch") edge=read(edge.cond)?edge.then:edge.else
      id=edge.target
      args=edge.args.map(read)
    }
    throw new Error("step bound")
  }

  return function mix({src,dst,seed,mask,frame_sha256}) {
    need(src.length<=256 && dst.length<=256,"contract bounds")
    const input=src.slice(), output=dst.slice()
    const value=run([input,output,BigInt(mask),BigInt(seed)])
    // Independent whole-buffer arithmetic, including untouched suffixes.
    const expected=dst.slice()
    let total=seed
    for (let i=0;i<Math.min(src.length,dst.length);i++) {
      expected[i]=(dst[i]+(src[i]^(mask&255)))&255
      total=(total+expected[i])>>>0
    }
    need(value===total && output.every((b,i)=>b===expected[i]) &&
         src.every((b,i)=>b===input[i]),"reference")
    const reply=new Uint8Array(8+output.length)
    new DataView(reply.buffer).setBigUint64(0,BigInt(value),true)
    reply.set(output,8)
    return {frame_sha256,result_sha256:digest(reply),value,output_hex:hex(output),status_word:0}
  }
}

export {request,method}
