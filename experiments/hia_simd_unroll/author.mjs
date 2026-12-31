// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Authoring helpers for canonical HIA assembly. Each operation below emits
// one HIA instruction. No HIA input is evaluated as JavaScript.
function source(vector,plans) {
  const text=[vector.slice(0,vector.indexOf("\n"))]
  let counter=0
  const line=s=>text.push(s)
  const types={r:"readbuf",m:"mutbuf",n:"u64",s:"usize",b:"bool",c:"u8",w:"u32"}
  const variable=t=>"v"+(counter++)+":"+types[t]
  const params=s=>s.split("").map(variable)
  function header(id,args,result) {
    counter=0
    const p=params(args)
    line("fn f"+id+"("+p+") -> ("+types[result]+") effects(read,write,trap) entry(b0)")
    line("block b0("+p+")")
    return p.map(s=>s.split(":")[0])
  }
  function block(id,args) {
    const p=params(args)
    line("block b"+id+"("+p+")")
    return p.map(s=>s.split(":")[0])
  }
  function instruction(t,op,args=[],attrs="") {
    const refs=args.map(a=>typeof a==="string"?a:num(a))
    const r=t?variable(t):"_"
    line("  "+r+" = "+op+"("+refs+")"+attrs)
    return r.split(":")[0]
  }
  const num=x=>instruction("n","const",[],' {"value":'+x+'}')
  const cast=(a,t="n")=>instruction(t,"int.cast",[a],' {"mode":"wrap"}')
  const invoke=(id,args,t="n")=>instruction(t,"call",args,' {"function":"f'+id+'"}')
  const len=x=>cast(instruction("s","buffer.len",[x]))
  const read=(x,i)=>instruction("n","buffer.load.u64.le",[x,cast(i,"s")])
  const put=(x,i,w)=>instruction(null,"buffer.store.u64.le",[x,cast(i,"s"),w])
  const choose=(cond,a,b)=>instruction("n","select",[cond,a,b])
  const op=(name,t="n")=>(a,b)=>instruction(t,name,[a,b])
  const add=op("int.add.wrap"),sub=op("int.sub.wrap"),mul=op("int.mul.wrap")
  const and=op("bit.and"),or=op("bit.or"),shl=op("int.shl.checked"),shr=op("int.shr.checked")
  const eq=op("compare.eq","b"),lt=op("compare.lt","b"),ge=op("compare.ge","b")
  const both=op("bool.and","b"),either=op("bool.or","b")
  const edge=(n,args)=>"b"+n+"("+args+")"
  const branch=(test,n,args,m,other=[])=>line("  branch "+test+" "+edge(n,args)+" "+edge(m,other))
  const jump=(n,args)=>line("  jump "+edge(n,args))
  const ret=v=>line("  ret("+v+")")
  const end=()=>line("end")

  // Calls f10, the original HIA parser and encoder, once per candidate.
  {
    const [input,out,scratch]=header(0,"rmm","w")
    const valid=both(ge(len(out),4096),ge(len(scratch),4096))
    branch(valid,2,[input,out,scratch],1)
    block(1,"")
    ret(cast(4294967295,"w"))
    const [a,b,c]=block(2,"rmm")
    const count=invoke(11,[a])
    branch(ge(count,1),3,[a,b,c,count],1)
    const [d,e,f,g]=block(3,"rmmn")
    const old=cast(invoke(10,[d,f,e],"w"))
    branch(lt(old,4097),4,[d,e,f,g],1)
    const [h,i,j,k]=block(4,"rmmn")
    const zero=num(0)
    instruction(null,"buffer.fill_range",[i,cast(zero,"s"),cast(4096,"s"),cast(zero,"c")])
    const width=and(shr(read(h,8),32),15)
    const arity=and(shr(read(h,8),8),15)
    const chains=choose(eq(arity,6),2,width)
    const endText=invoke(13,[j,i,width,chains,arity,k])
    ret(invoke(7,[h,i,zero,sub(invoke(1,[h]),12),endText],"w"))
    end()
  }
  // Bind five precise textual plans. Only the requested unroll width can
  // change. Every 8-byte load lies within a previously checked source size.
  {
    const [input]=header(11,"r","n")
    jump(1,[input])
    let index=1
    for (const value of Object.values(plans)) {
      const plan=value.replace(" hia_batch_"," u2_batch_")
      const [a]=block(index,"r")
      branch(eq(len(a),plan.length),index+1,[a],index+2,[a])
      const [b]=block(index+1,"r")
      const w=and(shr(read(b,8),32),255)
      let matches=either(eq(w,50),eq(w,52))
      const buf=Uint8Array.from(plan,c=>c.charCodeAt(0)), d=new DataView(buf.buffer)
      for (let pos=0;pos<plan.length;pos+=8) {
        const off=Math.min(pos,plan.length-8)
        let x=read(b,off), y=d.getBigUint64(off,true)
        if (off===8) {
          const mask=0xffffff00ffffffffn
          x=and(x,mask)
          y&=mask
        }
        matches=both(matches,eq(x,y))
      }
      branch(matches,20,[num(plan.trimEnd().split("\n").length-1+Number(plan[9]))],index+2,[b])
      index+=2
    }
    block(index,"r")
    ret(num(0))
    const [n]=block(20,"n")
    ret(n)
    end()
  }

  // Reuse dead inputs in logic. The high source slots v16..v22 map to
  // slots 8,3,9,1,10,4,0. Skip AAPCS64 v8..v15 after lane interleaving.
  {
    const [r,k,lane]=header(12,"nnn","n")
    const slot=choose(lt(r,8),r,and(shr(0x4a1938,mul(and(r,7),4)),15))
    const logical=add(mul(slot,k),lane)
    ret(choose(lt(logical,8),logical,add(logical,8)))
    end()
  }

  // Read the actual emitted Q body, interleave lanes and form LDP/STP.
  // Keep the original four-row and single-row loops as the cleanup suffix.
  {
    const [src,dst,width,chains,arity,body]=header(13,"mmnnnn","n")
    const pairCount=shr(width,1),memory=add(arity,1)
    const total=add(mul(sub(body,memory),width),mul(memory,pairCount))
    const cmp=add(0xf10000ff,shl(width,12))
    put(dst,64,cmp)
    put(dst,68,add(0x54000003,shl(add(total,4),5)))
    const tail=add(72,mul(total,4))
    put(dst,tail,add(0xd10000e7,shl(width,12)))
    put(dst,add(tail,4),cmp)
    put(dst,add(tail,8),add(0x54000002,shl(and(sub(0,add(total,2)),524287),5)))
    jump(1,[src,dst,width,chains,arity,body,num(0),num(0),num(72)])
    const [a,b,w,k,n,m,idx,lane,pos]=block(1,"mmnnnnnnn")
    const inst=and(read(a,add(72,shl(idx,2))),4294967295)
    const rd=invoke(12,[and(inst,31),k,lane])
    const rn=and(shr(inst,5),31)
    const rm=and(shr(inst,16),31)
    const load=lt(idx,n),mem=either(load,eq(add(idx,1),m))
    const pair=add(choose(load,0xacc10000,0xac810000),
      add(rd,add(shl(rn,5),shl(add(rd,1),10))))
    const fixed=eq(shr(inst,24),79)
    const left=shl(invoke(12,[rn,k,lane]),5)
    const right=choose(fixed,0,shl(invoke(12,[rm,k,lane]),16))
    const opcode=and(inst,choose(fixed,0xfffffc00,0xffe0fc00))
    const mapped=or(opcode,or(right,or(left,rd)))
    const keepTrailer=and(read(b,pos),0xffffffff00000000n)
    put(b,pos,or(keepTrailer,choose(mem,pair,mapped)))
    const next=add(lane,choose(mem,2,1)),at=add(pos,4)
    const more=lt(next,k),last=eq(add(idx,1),m),done=both(last,eq(next,k))
    const leftGroups=choose(done,sub(w,k),w)
    const nextOp=choose(more,idx,choose(last,0,add(idx,1)))
    const nextLane=choose(more,next,0)
    const size=mul(add(mul(m,2),9),4)
    branch(eq(leftGroups,0),2,[a,b,num(64),add(at,12),size],1,[a,b,leftGroups,k,n,m,nextOp,nextLane,at])
    const [x,y,p,q,bytes]=block(2,"mmnnn")
    put(y,q,and(read(x,p),4294967295))
    const cursor=add(q,4)
    branch(lt(4,bytes),2,[x,y,add(p,4),cursor,sub(bytes,4)],3,[cursor])
    const [endText]=block(3,"n")
    ret(endText)
    end()
  }
  text.push(vector.slice(vector.indexOf("\n")+1).replace(/^fn f0\(/,"fn f10(").trimEnd())
  const [headerLine,...defs]=text.join("\n").split("\nfn f")
  defs.sort((a,b)=>parseInt(a,10)-parseInt(b,10))
  return [headerLine,...defs].join("\nfn f")+"\n"
}

export {source}
