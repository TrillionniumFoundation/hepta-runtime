// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {literal,variable,add,sub,compare,evaluate} from "../hia_portable_choice/polynomial.mjs"
const need=(ok,why)=>{if(!ok)throw Error(why)}
const code=op=>op.split(".")[1]

// Interpret Core directly, without expression interning or a result cache.
// A forced side means the polynomial extension of one path. Concrete
// counterexamples and the numerical tests take the actual equality edge.
function interpret(doc,fn,args,ring,spend,forced) {
  const readFn=name=>doc.functions.find(f=>f.name===name)
  let b=fn.blocks[0]
  for (;;) {
    spend()
    const env=new Map(b.params.map((v,i)=>[v.name,args[i]]))
    const get=k=>env.get(k)
    for (const op of b.ops) {
      spend()
      const xs=op.args.map(get)
      let v
      if (op.op==="call") v=interpret(doc,readFn(op.attrs.function),xs,ring,spend)
      else if (op.op==="const") v=ring.literal(op.attrs.value)
      else if (op.op==="compare.eq") v=forced===undefined?xs[0]===xs[1]:forced
      else v=ring[code(op.op)](...xs)
      env.set(op.out[0].name,v)
    }
    const t=b.term
    if (t.op==="ret") return get(t.values[0])
    const next=t.op!=="branch"?t:get(t.cond)?t.then:t.else
    args=next.args.map(get)
    b=fn.blocks.find(block=>block.id===next.target)
  }
}
const integer={literal:x=>x,add:(x,y)=>(x+y)>>>0,sub:(x,y)=>(x-y)>>>0,
  mul:(x,y)=>Math.imul(x,y)>>>0}
function concrete(doc,fn,args) {
  let left=4096
  return interpret(doc,fn,args,integer,()=>{need(--left>=0,"concrete bound")})
}

// Call keys keep operand order. Only the commutative integer operations
// may reorder their two arguments. Names are local to each invocation.
function expand(doc,fn,side,spend) {
  const nodes=[], interned=new Map(), calls=new Map()
  let reusedOps=0, reusedCalls=0
  function intern(op,args,value) {
    if (["add","mul"].includes(op) && args[0]>args[1]) args.reverse()
    const key=JSON.stringify([op,args,value])
    if (interned.has(key)) {reusedOps++;return interned.get(key)}
    const index=nodes.length
    interned.set(key,index)
    nodes.push({op,args,value})
    return index
  }
  function inline(f,args) {
    const key=f.name+"("+args.join(",")+")"
    if (calls.has(key)) {reusedCalls++;return calls.get(key)}
    let block=f.blocks[0]
    for (;;) {
      spend()
      const locals=new Map(block.params.map((v,i)=>[v.name,args[i]]))
      for (const op of block.ops) {
        spend()
        const list=op.args.map(x=>locals.get(x))
        if (op.op==="compare.eq") continue
        let id
        if (op.op==="const") id=intern("const",[],op.attrs.value)
        else if (op.op==="call") id=inline(doc.functions.find(x=>x.name===op.attrs.function),list)
        else id=intern(code(op.op),list)
        locals.set(op.out[0].name,id)
      }
      const t=block.term
      if (t.op==="ret") {
        const id=locals.get(t.values[0])
        calls.set(key,id)
        return id
      }
      const edge=t.op==="branch"?(side?t.then:t.else):t
      args=edge.args.map(x=>locals.get(x))
      block=f.blocks.find(x=>x.id===edge.target)
    }
  }
  const params=fn.params.map((_,i)=>intern("input",[],i))
  const result=inline(fn,params)
  return {nodes,result,reusedOps,reusedCalls}
}

function analyze({doc,model},limit,{mul,charge}) {
  const ring={literal,add,sub,mul}
  let work=0
  function spend() { if (++work>limit) throw new RangeError("inline_limit") }
  const checks=[],paths=[]
  for (const f of doc.functions) {
    const root=f===doc.functions.at(-1)
    for (const side of root && model.guard?[false,true]:[false]) {
      const params=f.params.map((_,i)=>variable(i))
      const direct=interpret(doc,f,params,ring,spend,side)
      const graph=expand(doc,f,side,spend)
      const values=[]
      for (const {op,args,value} of graph.nodes) {
        values.push(op==="input"?params[value]:op==="const"?literal(value):
          ring[op](...args.map(i=>values[i])))
      }
      const replay=compare(direct,values[graph.result],params.length,charge)
      need(replay.equal,"inlining disagreement")
      checks.push({fn:f.name,side:root && model.guard?side:null,terms:direct.size,
        expressions:graph.nodes.length-params.length,sharedExpressions:graph.reusedOps,
        sharedCalls:graph.reusedCalls})
      if (root) paths.push({side,direct,graph})
    }
  }
  return {work,checks,paths}
}

function diagonal(poly,[left,right]) {
  const out=new Map()
  for (const [key,value] of poly) {
    const k=key.replaceAll(String(right),String(left)).split("").sort().join("")
    const c=BigInt.asUintN(32,(out.get(k)??0n)+value)
    if (c) out.set(k,c)
    else out.delete(k)
  }
  return out
}

function equivalence({doc,model},paths,candidate,charge) {
  const root=doc.functions.at(-1), guard=model.guard, results=[]
  for (const {side,direct} of paths) {
    const restrict=p=>side?diagonal(p,guard):p
    const relation=compare(restrict(direct),restrict(candidate),root.params.length,charge)
    if (relation.equal) { results.push(relation.basis);continue }
    const inputs=relation.counterexample.inputs.slice()
    if (guard) {
      const [i,j]=guard
      if (side) inputs[j]=inputs[i]
      else if (inputs[i]===inputs[j]) {
        // Degree <= 48. A nonzero diagonal value cannot be followed by
        // 49 consecutive zeros because the 49th forward difference vanishes.
        const original=inputs[j]
        for (let step=1;step<=49;step++) {
          inputs[j]=original+step
          if (evaluate(direct,inputs)!==evaluate(candidate,inputs)) break
        }
      }
      need((inputs[i]===inputs[j])===side,"witness side")
    }
    const expected=concrete(doc,root,inputs), observed=evaluate(candidate,inputs)
    need(expected===evaluate(direct,inputs) && expected!==observed,"witness replay")
    return {equal:false,counterexample:{inputs,expected,observed}}
  }
  return {equal:true,bases:results}
}
export {analyze,equivalence,concrete}
