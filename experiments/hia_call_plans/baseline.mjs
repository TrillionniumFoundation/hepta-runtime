// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Independent exact template for the direct typed AArch64 backend.
// The template is only a checker. The returned baseline always comes from HIA.
const need=(ok,why)=>{if (!ok) throw Error(why)}
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b)
const label=s=>typeof s==="string" && /^[A-Za-z][A-Za-z0-9_]{0,62}$/.test(s)
const binary=new Map([["int.add.wrap",0x8b010000],["int.sub.wrap",0xcb010000],
  ["int.mul.wrap",0x9b017c00]])
const stack=(reg,at,load)=>{
  need(Number.isInteger(at) && at>=16 && at%16===0 && at+8<=4096,"slot")
  return (load?0xf94003e0:0xf90003e0)+128*at+reg
}

// Earlier helpers only, forward block edges only, one optional equality
// split on two public parameters. Core admission runs separately.
function inspectCore(doc,symbol) {
  need(doc.schema==="hepta.hia.program.v9" && same(doc.exports,[symbol]) &&
    label(symbol) && !["main","start"].includes(symbol),"one export")
  const list=doc.functions, funcs=new Map(), words=[], items=[]
  need(list.length>=2 && list.length<=12 && list.at(-1).name===symbol,"function list")
  let guard=null
  for (const f of list) {
    const arity=f.params.length, blocks=new Map(f.blocks.map(b=>[b.id,b]))
    need(label(f.name) && !funcs.has(f.name) && arity>=1 && arity<=6 &&
      f.params.every(v=>v.type==="u32") && same(f.returns,["u32"]) &&
      same(f.effects,[]),"pure signature")
    need(f.blocks.length>0 && f.blocks.length===blocks.size && blocks.size<=16 &&
      f.entry===f.blocks[0].id && same(f.blocks[0].params,f.params),"entry")
    const slots=new Map()
    for (const b of f.blocks) {
      need(b.params.length<=12 && b.params.every(v=>v.type==="u32"),"block formals")
      for (const v of b.params.concat(b.ops.flatMap(op=>op.out))) {
        need(!slots.has(v.name) && slots.size<128,"SSA")
        slots.set(v.name,1024+16*slots.size)
      }
    }
    const item={name:f.name,arity,blocks:blocks.size,offset:words.length*4,
      calls:[],frame:4096,maxDepth:1}
    const reachable=new Set([f.entry]), starts=new Map(), branches=[]
    const load=(r,v)=>words.push(stack(r,slots.get(v),true))
    const store=(r,v)=>words.push(stack(r,slots.get(v),false))
    words.push(0xd14007ff,0xf90003fe)
    f.params.forEach(({name},i)=>{words.push(0xd3407c00+33*i);store(i,name)})
    for (const b of f.blocks) {
      need(reachable.has(b.id),"dead block")
      starts.set(b.id,words.length)
      const defined=new Set(b.params.map(p=>p.name))
      let condition
      for (const op of b.ops) {
        const args=op.args, attrs=op.attrs, eq=op.op==="compare.eq"
        need(args.every(a=>defined.has(a)) && op.out.length===1 &&
          op.out[0].type===(eq?"bool":"u32"),"operand")
        const dst=op.out[0].name
        if (op.op==="call") {
          const info=funcs.get(attrs.function)
          need(info && args.length===info.arity && Object.keys(attrs).length===1,"prior callee")
          args.forEach((v,i)=>load(i,v))
          const from=4*words.length
          words.push(0x94000000+(((info.offset-from)/4)&0x3ffffff))
          item.calls.push({from,to:info.offset,name:info.name})
          item.maxDepth=Math.max(item.maxDepth,info.maxDepth+1)
        } else if (op.op==="const") {
          const x=attrs.value
          need(!args.length && Object.keys(attrs).length===1 &&
            Number.isInteger(x) && x>=0 && x<=0xffffffff,"u32 constant")
          words.push(0xd2800000+32*(x&65535),0xf2a00000+32*(x>>>16),0xf2c00000,0xf2e00000)
        } else {
          need(args.length===2 && same(attrs,{}) && (eq || binary.has(op.op)),"operation")
          load(0,args[0]);load(1,args[1])
          if (eq) {
            const pair=args.map(x=>f.params.findIndex(p=>p.name===x))
            need(!guard && f.name===symbol && b.id===f.entry && op===b.ops.at(-1) &&
              b.term.op==="branch" && pair.every(i=>i>=0) && pair[0]!==pair[1],"guard")
            guard=pair
            condition=dst
            words.push(0xeb01001f,0x9a9f17e0,0xd3400000)
          } else words.push(binary.get(op.op),0xd3407c00)
        }
        store(0,dst)
        if (!eq) defined.add(dst)
      }
      function edge(e) {
        const dest=blocks.get(e.target)
        need(dest && !starts.has(e.target) && e.args.length===dest.params.length &&
          e.args.every(v=>defined.has(v)),"forward edge")
        reachable.add(e.target)
        e.args.forEach((v,i)=>{load(0,v);words.push(stack(0,16*(i+1),false))})
        dest.params.forEach(({name},i)=>{words.push(stack(0,16*(i+1),true));store(0,name)})
        branches.push([words.length,e.target])
        words.push(0)
      }
      const t=b.term
      if (t.op==="ret") {
        need(t.values.length===1 && defined.has(t.values[0]),"return")
        load(0,t.values[0])
        words.push(0xf94003fe,0x914007ff,0xd65f03c0)
      } else if (t.op==="jump") edge(t)
      else {
        need(t.op==="branch" && condition && t.cond===condition,"branch")
        load(0,condition)
        const at=words.length
        words.push(0)
        edge(t.then)
        words[at]=0xb4000000+(words.length-at)*32
        edge(t.else)
      }
    }
    for (const [at,next] of branches) words[at]=0x14000000+starts.get(next)-at
    item.size=words.length*4-item.offset
    items.push(item)
    funcs.set(f.name,item)
  }
  const seen=new Set()
  function visit(name) {
    if (seen.has(name)) return
    seen.add(name)
    for (const call of funcs.get(name).calls) visit(call.name)
  }
  visit(symbol)
  need(seen.size===list.length,"unused function")
  return {words,items,guard}
}

function checkObject({words,items},actual) {
  const size=words.length*4, symbols=Math.ceil((64+size)/8)*8
  const strings=symbols+24*(items.length+1)
  const names="\0"+items.map(f=>f.name+"\0").join("")
  const labels="\0.text\0.symtab\0.strtab\0.shstrtab\0"
  const sh=strings+names.length, table=Math.ceil((sh+labels.length)/8)*8
  need(actual.length===table+320,"baseline size")
  const bytes=new Uint8Array(actual.length), v=new DataView(bytes.buffer)
  const u16=(p,n)=>v.setUint16(p,n,true)
  const u32=(p,n)=>v.setUint32(p,n,true)
  const text=(p,s)=>bytes.set(Uint8Array.from(s,c=>c.charCodeAt(0)),p)
  u32(0,0x464c457f);u32(4,0x10102);u16(16,1);u16(18,183);u32(20,1)
  u32(40,table);u16(52,64);u16(58,64);u16(60,5);u16(62,4)
  words.forEach((w,i)=>u32(64+i*4,w))
  let at=1
  items.forEach(({name,offset,size},i)=>{
    const pos=symbols+24*(i+1)
    u32(pos,at);bytes[pos+4]=i===items.length-1?18:2
    u16(pos+6,1);u32(pos+8,offset);u32(pos+16,size)
    at+=name.length+1
  })
  text(strings,names);text(sh,labels)
  function section(i,n,t,f,start,len,link,info,align,entry) {
    const p=table+i*64
    u32(p,n);u32(p+4,t);u32(p+8,f);u32(p+24,start);u32(p+32,len)
    u32(p+40,link);u32(p+44,info);u32(p+48,align);u32(p+56,entry)
  }
  section(1,1,1,6,64,size,0,0,4,0)
  section(2,7,2,0,symbols,strings-symbols,3,items.length,8,24)
  section(3,15,3,0,strings,names.length,0,0,1,0)
  section(4,23,3,0,sh,labels.length,0,0,1,0)
  need(bytes.every((b,i)=>actual[i]===b),"baseline byte disagreement")
}

function baseline(tools,source,symbol) {
  need(typeof source==="string" && source.length<=8192 &&
    source.startsWith("hia-asm.v2 ") && !/[^\x20-\x7e\n]/.test(source),"v2 source")
  const raw=Uint8Array.from(source,c=>c.charCodeAt(0))
  const front=tools.front(raw,65536,6000000,262144,true)
  need(front.n>0 && front.n<=32768,"frontend")
  const core=front.out.slice(0,front.n)
  const call=key=>tools[key](core,4194304,36000000,4194304,true)
  const admission=call("admit")
  need(admission.n===0,"admission")
  const text=String.fromCharCode(...core), doc=JSON.parse(text)
  need(text===JSON.stringify(doc),"canonical Core")
  const model=inspectCore(doc,symbol)
  const compiled=call("typed")
  need(compiled.n>320 && compiled.n<=65536,"direct typed output")
  const bytes=compiled.out.slice(0,compiled.n)
  checkObject(model,bytes)
  const steps={front:front.steps,admit:admission.steps,typed:compiled.steps}
  return {doc,model,core,bytes,steps}
}
export {inspectCore,checkObject,baseline}
