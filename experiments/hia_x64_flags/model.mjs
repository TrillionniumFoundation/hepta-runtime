// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Independent, strict symbolic readers for the actual ARM64 and x86 bodies.
// A term denotes one wrapping 32-bit operation or a Boolean predicate.
const need=(ok,reason)=>{if(!ok)throw Error(reason)}
function term(op,...args) {
  need(args.every(x=>typeof x==="string"),"undefined operand")
  const text=op+"("+args.join(",")+")"
  need(text.length<=16384,"term bound")
  return text
}
const inv=x=>x.startsWith("!")?x.slice(1):"!"+x
const mux=(c,a,b)=>c.startsWith("!")?term("if",inv(c),b,a):term("if",c,a,b)
const pair=(c,a,b)=>[mux(c,a[0],b[0]),mux(c,a[1],b[1])]
const input=n=>{
  need(Number.isInteger(n) && n>=1 && n<=6,"arity")
  return Array.from({length:10},(_,i)=>i<n?"x"+i:null)
}
const use=(w,i)=>{
  need(typeof w[i]==="string","uninitialized register")
  return w[i]
}

function armModel(words,n) {
  const w=input(n)
  let flags=null
  const get=i=>use(w,i)
  function condition(k) {
    need(flags && [0,1,2,3,8,9].includes(k),"condition")
    const [c,z]=flags
    const pred=k<2?z:k<4?c:term("and",c,inv(z))
    return k&1?inv(pred):pred
  }
  function compare(a,b) { return [inv(term("lt",a,b)),term("eq",a,b)] }
  need(words.length<=64 && words.at(-1)===0xd65f03c0,"A64 RET")
  for (const word of words.slice(0,-1)) {
    const d=word&31,a=word>>>5&31,b=word>>>16&31,k=word>>>12&15
    const op=(word&0xffe0fc00)>>>0
    const bits=m=>(word&m)>>>0
    if (op===0x6b000000 && d===31) flags=compare(get(a),get(b))
    else if (bits(0xfffffc1f)===0x7200001f) flags=["0",term("even",get(a))]
    else if (bits(0xffe00c10)===0x7a400000) {
      const backup=[String(word>>>1&1),String(word>>>2&1)]
      flags=pair(condition(k),compare(get(a),get(b)),backup)
    } else {
      need(d<10,"A64 destination")
      if (bits(0xfffffc00)===0x5a9f3000) w[d]=mux(condition(2),"4294967295",get(a))
      else if (bits(0xffe00c00)===0x1a800000) w[d]=mux(condition(k),get(a),get(b))
      else if (op===0x2b000000) {
        const x=get(a),y=get(b)
        w[d]=term("add",x,y)
        flags=[term("carry",x,y),term("eq",w[d],"0")]
      } else if (op===0x1b007c00) w[d]=term("mul",get(a),get(b))
      else if (op===0x4a000000) w[d]=term("xor",get(a),get(b))
      else if (op===0x2a000000) w[d]=term("or",get(a),get(b))
      else if (op===0x0a200000) w[d]=term("and",term("not",get(b)),get(a))
      else if (op===0x4b000000) w[d]=term("sub",get(a),get(b))
      else if (bits(0xffe08000)===0x0b000000) {
        const shift=word>>>10&31
        w[d]=shift?term("add",term("shl",get(b),String(shift)),get(a)):
          term("add",get(a),get(b))
      } else throw Error("outside A64 model")
    }
  }
  return {result:get(0),w,flags}
}

function x86Model(bytes,arity,win) {
  const w=input(arity)
  const regs=win?[1,2,8,9,10,11]:[7,6,2,1,8,9]
  const base=win?8:-24,slot=base+16
  const reads=new Set(),writes=new Set()
  let pc=0,acc=null,cc=null,ax=null,flags=null,alt=null
  const byte=()=>{need(pc<bytes.length,"x86 truncation");return bytes[pc++]}
  const exact=(...seq)=>{for(const b of seq)need(byte()===b,"x86 encoding")}
  const disp=()=>byte()<<24>>24
  function touch(set,off,count) {
    for(let i=0;i<count;i++)set.add(off+i)
  }
  function readSlot(mod,off,size,writing=false) {
    exact(mod,0x24,off&255)
    touch(writing?writes:reads,off,size)
  }
  function operand(high,write) {
    const m=byte()
    if (m===0x44 && !high) {
      exact(0x24)
      const off=disp(),idx=(off-base)/4
      need(Number.isInteger(idx) && idx>=0 && idx<4,"spill extent")
      touch(write?writes:reads,off,4)
      return idx+6
    }
    need((m&248)===192,"register operand")
    const i=regs.indexOf((m&7)+(high?8:0))
    need(i>=0,"volatile set")
    return i
  }
  for (let i=4;win && i<arity;i++) {
    exact(0x44,0x8b,i===4?0x54:0x5c,0x24,8*(i+1))
    touch(reads,8*(i+1),4)
  }
  function test() {need(typeof cc?.[1]==="string","undefined ZF");return cc[1]}
  const value=()=>{need(typeof acc==="string","EAX state");return acc}
  while (pc<bytes.length) {
    let op=byte()
    if (op===0x89 && bytes[pc]===(win?0xc8:0xf8)) {
      exact(win?0xc8:0xf8,0xc3)
      need(pc===bytes.length,"after RET")
      const sorted=s=>[...s].sort((x,y)=>x-y)
      return {state:{result:use(w,0),w,flags},reads:sorted(reads),writes:sorted(writes)}
    }
    if (op===0x66) {
      const code=byte()
      if (code===0x89) {
        readSlot(0x44,slot,2,true)
        need(ax,"undefined AX")
        flags=ax
      } else if (code===0xc7) {
        readSlot(0x44,slot+2,2,true)
        alt=[byte(),byte()]
        need(alt.every(i=>i<2),"C/Z fallback")
        alt=alt.map(String)
      } else if (code===0x83) {
        readSlot(0x7c,slot,2)
        exact(1)
        need(flags,"undefined status")
        // Word C+256*Z equals one precisely for C=1,Z=0.
        cc=[null,term("and",flags[0],inv(flags[1]))]
      } else if (code===0x0f) {
        const cond=byte()
        need((cond===0x44 || cond===0x45) && ax && alt,"conditional word")
        readSlot(0x44,slot+2,2)
        ax=pair(cond===0x44?test():inv(test()),alt,ax)
      } else throw Error("x86 word")
      continue
    }
    if (op===0x80) {
      exact(0x7c,0x24)
      const off=disp()
      need(flags && (off===slot || off===slot+1),"status byte")
      exact(1);touch(reads,off,1)
      cc=[null,flags[off-slot]]
      continue
    }
    if (op===0x0f && (bytes[pc]===0x92 || bytes[pc]===0x93)) {
      const choose=byte()
      exact(0xc0,0x0f,0x94,0xc4)
      need(typeof cc?.[0]==="string","undefined CF")
      ax=[choose===0x92?cc[0]:inv(cc[0]),test()]
      acc=null
      continue
    }
    const high=op===0x41
    if (high) op=byte()
    if (op===0x0f) op+=byte()*256
    if (!high && op===0xb8) {
      exact(255,255,255,255)
      acc="4294967295";ax=null
    } else if (!high && op===0xf7) {
      exact(0xd0);acc=term("not",value());ax=null
    } else if (!high && op===0xa8) {
      exact(1);cc=["0",term("even",value())]
    } else if (!high && op===0xc1) {
      exact(0xe0)
      const count=byte()
      need(count>=1 && count<=31,"shift")
      acc=term("shl",value(),String(count));ax=null;cc=null
    } else {
      const i=operand(high,op===0x89)
      if (op===0x89) {w[i]=value();continue}
      const x=use(w,i)
      if (op===0x8b) acc=x
      else if (op===0x3b) {cc=[term("lt",value(),x),term("eq",value(),x)];continue}
      else if (op===0x440f || op===0x450f)
        acc=mux(op===0x440f?test():inv(test()),x,value())
      else {
        const kind=({3:"add",11:"or",35:"and",43:"sub",51:"xor",44815:"mul"})[op]
        need(kind,"x86 opcode")
        const left=value()
        acc=term(kind,left,x)
        cc=kind==="add"?[term("carry",left,x),term("eq",acc,"0")]:null
      }
      ax=null
    }
  }
  throw Error("missing RET")
}

function compare(words,code,n,win) {
  const wanted=armModel(words,n),actual=x86Model(code,n,win)
  need(JSON.stringify(wanted)===JSON.stringify(actual.state),"register or status mismatch")
  return actual
}
export {armModel,x86Model,compare}
