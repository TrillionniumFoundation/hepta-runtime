// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {budget,literal,variable,sub,add,evaluate,compare} from "./polynomial.mjs"
import {chooser,decode} from "./choice.mjs"
import {demo} from "./demo.mjs"

const assert = (condition,label) => { if (!condition) throw new Error(label) }
const equal = (a,b) => a.length===b.length && a.every((v,i)=>b[i]===v)

function arithmetic() {
  let state=80429
  function next() {
    state=(Math.imul(1664525,state)+1013904223)>>>0
    return state
  }
  const x=variable(0), y=variable(1), zero=literal(0)
  // Independent ordinary integer evaluations on a determining 7 by 7 grid.
  let accepts=0, witnesses=0
  for (let t=0;t<192;t++) {
    const {mul,charge}=budget()
    const i=next()%7,j=next()%7,scale=2**(next()%8+24)
    let p=literal(scale)
    for (let a=0;a<i;a++) p=mul(p,sub(x,literal(a)))
    for (let b=0;b<j;b++) p=mul(p,sub(y,literal(b)))
    if (t%4===0) p=add(p,mul(literal(next()),x))
    let nonzero=false
    for (let a=0;a<=6;a++) for (let b=0;b<=6;b++)
      if (evaluate(p,[a,b])) nonzero=true
    const r=compare(p,zero,2,charge)
    assert(r.equal===!nonzero,"grid")
    if (r.equal) accepts++
    else {
      const w=r.counterexample
      assert(evaluate(p,w.inputs)===w.expected && w.expected!==0 && w.observed===0,"witness")
      witnesses++
    }
  }
  const {mul,charge}=budget()
  let p=literal(1)
  for (let i=0;i<34;i++) {
    p=mul(p,sub(x,literal(i)))
    const test=compare(p,zero,1,charge)
    assert(test.equal===(i===33),"factorial valuation")
    if (!test.equal) assert(test.counterexample.inputs[0]===i+1,"first difference")
  }
  return {accepts,witnesses,factorials:34}
}

function instructionTests() {
  const {mul}=budget(), end=0xd65f03c0
  const cases=[
    [0x52800000,0x72a24680],[0x12800000],[0x52800020],[0x12a00020],
    [0x11000400],[0x51000400],[0x0b017c00],[0x4b017c00],[0x1b010800],
    [0x531b6820],[0x2a0103e0],[0x2a2003e0],[0x4b0003e0],[0x1b017c00]]
  const inputs=[0,1,2,3,0xffff,0x80000000,0xfffffffe,0xffffffff]
  let points=0
  for (const a of inputs) for (const b of inputs) {
    const expected=[0x12340000,-1,1,~65536,a+1,a-1,a+(b<<31),a-(b<<31),
      Math.imul(a,b)+17,b<<5,b,~a,-a,Math.imul(a,b)]
    cases.forEach((code,i)=>{
      const p=decode([...code,end],3,mul)
      assert(evaluate(p,[a,b,17])===(expected[i]>>>0),"word "+i)
      points++
    })
  }
  const invalid=[[],[0], [end,end],[0x0b070000,end],[0x0b01000a,end],
    [0x110003e0,end],[0x5280001f,end],[0x72a00000,end],[0x0b410000,end],[0x53008000,end]]
  for (const words of invalid) {
    let refused=false
    try { decode(words,2,mul) } catch (e) { refused=e instanceof RangeError }
    assert(refused,"instruction domain")
  }
  return {points,refusals:invalid.length}
}

function replay(lib) {
  const choose=chooser(lib)
  const rows=[],kept={}
  const names=["pair","scale","dot","carry","negative","wrap","double","high","identity","voidop"]
  for (const name of names) {
    const a=choose(demo(1,name)), b=choose(demo(2,name))
    assert(a.receipt.action==="SelectCandidate" && equal(a.bytes,b.bytes) &&
      JSON.stringify(a.receipt)===JSON.stringify(b.receipt),"joint "+name)
    const r=a.receipt
    assert(r.comparison.basis===(["wrap","double"].includes(name)?"binomial":"monomial"),"method")
    rows.push({name,base:r.base,selected:r.candidate,basis:r.comparison.basis})
  }
  function refuse(label,q,why,overrides={}) {
    const a=chooser({...lib,...overrides})(q)
    const baseline=lib.scalar.assemble(q.source,q.symbol).bytes
    const r=a.receipt
    assert(r.action==="KeepBaseline" && r.reason===why && equal(a.bytes,baseline),label+" "+r.reason)
    kept[label]={reason:why,example:r.comparison?.counterexample ?? null}
    return r
  }
  const pair=demo()
  const modify=(plan,from,to)=>({...plan,plan:plan.plan.replace(from,to)})
  refuse("policy",{...pair,objective:"baseline"},"explicit_baseline")
  refuse("threshold",{...pair,minimumSaving:249},"below_threshold")
  refuse("symbol",modify(pair,"pair","other"),"identity")
  refuse("arity",modify(pair,"02 2","02 3"),"identity")
  refuse("undefined",modify(pair,"w1","w3"),"invalid_plan")
  refuse("flag",{...pair,plan:"HIAREG02 2 pair\ntst.1 w0\nret\n"},"unsupported_word")
  refuse("wrongAdd",modify(pair," 10\n"," 11\n"),"counterexample")
  refuse("missingTerm",modify(demo(2,"dot"),"w4 w5","w4 w4"),"counterexample")
  for (const [name,from,to,inputs] of [["wrap","2147483648","1073741824",[2]],
                                        ["double","1073741824","536870912",[2,2]]]) {
    const q=demo(2,name)
    q.source=q.source.replace(from,to)
    const r=refuse(name,q,"counterexample")
    assert(equal(r.comparison.counterexample.inputs,inputs),"minimal witness")
  }
  refuse("complexity",{...pair,plan:"HIAREG02 2 pair\n"+"mul w0 w0 w0\n".repeat(6)+"ret\n"},"expression_limit")
  for (const [label,pos] of [["firstWord",64],["header",15],["table",-1]])
    refuse(label,pair,"object_disagreement",{build:(...args)=>{
      const r=lib.build(...args)
      r.bytes[pos<0 ? r.bytes.length+pos : pos]^=1
      return r
    }})
  const bySize=choose({...pair,objective:"objectBytes"})
  assert(bySize.receipt.saving===bySize.receipt.base.objectBytes-bySize.bytes.length &&
    bySize.receipt.action==="SelectCandidate","objectBytes")
  const rejected=[]
  for (const [label,change] of [["source",{source:"bad"}],["symbol",{symbol:"other"}],
      ["objective",{objective:"faster"}],["threshold",{minimumSaving:-1}],
      ["width",{source:pair.source.replaceAll("u32","u64")} ]]) {
    let invalid=false
    try { choose({...pair,...change}) } catch { invalid=true }
    assert(invalid,"expected refusal "+label)
    rejected.push(label)
  }
  return {arithmetic:arithmetic(),instructions:instructionTests(),generatedCodeExecuted:false,
    sources:2*names.length,rows,kept,rejected,objectSaving:bySize.receipt.saving}
}
export {replay}
