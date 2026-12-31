// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Optional transparent proposal. Never used implicitly by choose or artifact.
function suggest(name,arity,{nodes,result}) {
  const uses=new Map(), live=new Map(), words=[]
  function mark(i) {
    if (!uses.has(i)) {
      uses.set(i,0)
      for (const a of nodes[i].args) mark(a)
    }
    uses.set(i,uses.get(i)+1)
  }
  mark(result)
  for (let i=0;i<arity;i++) if (uses.has(i)) live.set(i,i)
  for (let i=arity;i<nodes.length;i++) {
    if (!uses.has(i)) continue
    const {op,args,value}=nodes[i]
    const operands=args.map(a=>"w"+live.get(a))
    for (const a of args) {
      uses.set(a,uses.get(a)-1)
      if (!uses.get(a)) live.delete(a)
    }
    const busy=new Set(live.values())
    let r=0
    while (busy.has(r)) r++
    if (r>=10) throw new RangeError("register_limit")
    live.set(i,r)
    words.push(op==="const"?"lit w"+r+" "+value:op+" w"+r+" "+operands.join(" "))
  }
  if (live.get(result)!==0) words.push("mov w0 w"+live.get(result))
  const plan=["HIAREG02 "+arity+" "+name,...words,"ret",""].join("\n")
  if (plan.length>4096) throw new RangeError("plan_size")
  return plan
}
export {suggest}
