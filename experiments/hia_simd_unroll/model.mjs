// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Independent symbolic readback of registers and branch targets.
const need=(ok,why)=>{if(!ok) throw Error(why)}
const opcodes=new Map([
  [0x6ea03400,"cmhi"],[0x4ea09c00,"mul"],[0x6e201c00,"eor"],[0x6e601c00,"bsl"],
  [0x4f3f5400,"shl.31"],[0x4f210400,"sshr.31"],[0x4f305400,"shl.16"],
  [0x4e601c00,"bic"],[0x4ea08400,"add"],[0x4ea01c00,"orr"],[0x6ea08c00,"cmeq"],
  [0x6ea03c00,"cmhs"],[0x6ea08400,"sub"],[0x4e201c00,"and"]
])

const expr=(op,args)=>op+"("+args.join(",")+")"
function expected(plan) {
  const [head,...lines]=plan.trimEnd().split("\n")
  const arity=Number(head.split(" ")[1])
  const env=new Map(Array.from({length:arity},(_,i)=>["v"+i,"p"+i]))
  const get=k=>{need(env.has(k),"undefined plan value");return env.get(k)}
  for (const line of lines) {
    const [op,d,...args]=line.split(" ")
    if (op==="ret") return get(d)
    if (op==="bsl") args.unshift(d)
    env.set(d,expr(op,args.map(get)))
  }
  throw Error("no result")
}

function checkBody(words,arity,groups,answer,scalar=false) {
  const paired=groups>1
  const regs=new Map(),access=[],used=new Set()
  const cursors=Array(7).fill(0)
  let reads=0,writes=0,arithmetic=0,depth=0
  function register(r) {
    need(r<8 || r>=16 && r<32,"preserved vector register")
    used.add(r)
    return r
  }
  function get(r) {
    need(regs.has(register(r)),"uninitialized register")
    return regs.get(r)
  }
  for (const w of words) {
    const d=register(w&31),a=(w>>>5)&31,m=(w>>>16)&31
    const mask=paired?0xffff8000:0xfffffc00, kind=(w&mask)>>>0
    const read=kind===(paired?0xacc10000:scalar?0xbc404400:0x3cc10400)
    const write=kind===(paired?0xac810000:scalar?0xbc004400:0x3c810400)
    if (read || write) {
      need(read ? a<arity : a===6,"column")
      const names=paired?[d,register((w>>>10)&31)]:[d]
      need(new Set(names).size===names.length,"repeated register pair")
      if (read) {
        reads++
        for (const r of names) regs.set(r,{g:cursors[a]++,expression:"p"+a,depth:0})
      } else {
        writes++
        for (const r of names) {
          const x=get(r)
          need(x.g===cursors[a]++ && x.expression===answer,"wrong lane or answer")
          depth=Math.max(depth,x.depth)
        }
      }
      access.push(read ? [names,[]] : [[],names])
      continue
    }
    const immediate=w>>>24===79
    const op=opcodes.get((w&(immediate?0xfffffc00:0xffe0fc00))>>>0)
    need(op,"unrecognized NEON opcode")
    const sources=immediate?[a]:op==="bsl"?[d,a,m]:[a,m]
    const args=sources.map(get)
    const g=args[0].g
    need(args.every(x=>x.g===g),"cross-lane read")
    regs.set(d,{g,expression:expr(op,args.map(x=>x.expression)),
      depth:Math.max(...args.map(x=>x.depth))+1})
    access.push([[d],sources])
    arithmetic++
  }
  need(cursors.every((n,i)=>n===(i<arity||i===6?groups:0)),"column advance")
  let peak=0
  const live=new Set()
  for (const [defs,uses] of access.reverse()) {
    for (const d of defs) {need(live.has(d),"unused assignment");live.delete(d)}
    for (const a of uses) live.add(a)
    peak=Math.max(peak,live.size)
  }
  need(live.size===0,"read before input")
  return {reads,writes,arithmetic,distinct:used.size,peak,depth}
}

// A branch target independent of the encoder's displacement arithmetic.
function branch(words,pc,base) {
  const w=words[pc]
  need(((w&0xff00001f)>>>0)===base,"branch condition")
  return pc+((w<<8)>>13)
}
function verifyKernel(words,groups,ref,plan) {
  const scalar=ref.words.map(Number),arity=ref.params
  const answer=expected(plan)
  const suffix=words.length-scalar.length
  need(suffix>=0 && scalar.every((w,i)=>w===words[suffix+i]),"original cleanup")
  const loops=[]
  const chunks=groups===1 ? [1] : [groups,1]
  let at=0
  for (const width of chunks) {
    const count=4*width
    need(words[at]===0xf10000ff+1024*count,"group comparison")
    const end=branch(words,at+1,0x54000003)
    need(end>at+5 && end<words.length && words[end-3]===0xd10000e7+count*1024 &&
      words[end-2]===words[at] && branch(words,end-1,0x54000002)===at+2,"vector loop")
    const ops=checkBody(words.slice(at+2,end-3),arity,width,answer)
    loops.push({count,instructions:end-at-2,...ops})
    at=end
    if (width>1) need(end===suffix,"vector fallback")
  }
  const last=words.length-1
  need(branch(words,at,0xb4000007)===last && words[last]===0xd65f03c0 &&
       words[last-2]===0xf10004e7 && branch(words,last-1,0x54000001)===at+1,"scalar loop")
  const tail=checkBody(words.slice(at+1,last-2),arity,1,answer,true)
  loops.push({count:1,instructions:last-at-1,...tail})
  const [main]=loops
  const remainders=[]
  for (let i=0;i<main.count;i++) {
    let counts
    for (const n of [i,main.count+i,2*main.count+i,131072+i]) {
      let left=n,rows=0
      const repetitions=[]
      for (const l of loops) {
        const repeat=Math.floor(left/l.count)
        repetitions.push(repeat)
        left-=l.count*repeat
        rows+=l.count*repeat
      }
      need(rows===n && left===0 && repetitions.at(-1)===(n&3) &&
           (groups===1 || repetitions[1]===(i>>>2)),"remainder")
      counts=groups===1 ? [0,i] : repetitions.slice(1)
    }
    remainders.push(counts)
  }
  return {groups,word_count:words.length,bytes_per_row:4*(arity+1),
    instructions_per_row:main.instructions/main.count,loops,remainders}
}

export {verifyKernel}
