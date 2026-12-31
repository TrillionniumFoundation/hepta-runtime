// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {armModel} from "../hia_x64_flags/model.mjs"

// The reader produces terms, never host code. Small concrete checks may refute
// unbound proposals. Even matching all probes cannot authorize a proposal.
function parse(term) {
  let i=0
  function expr(depth) {
    if (depth>120) throw Error("depth")
    if (term[i]==="!") {i++;return ["!",expr(depth+1)]}
    const part=/^(x[0-5]|[0-9]+|[a-z]+)/.exec(term.slice(i))?.[0]
    if (!part) throw Error("term")
    i+=part.length
    if (term[i]!=="(") return part
    i++
    const a=[part,expr(depth+1)]
    while (term[i]===",") {i++;a.push(expr(depth+1))}
    if (term[i++]!==")") throw Error("term")
    return a
  }
  const result=expr(0)
  if (i!==term.length) throw Error("trailing")
  return result
}
function value(node,args) {
  if (typeof node==="string") return node[0]==="x"?args[Number(node[1])]:Number(node)
  const [op,a,b,c]=node,x=value(a,args)
  if (op==="if") return value(x?b:c,args)
  if (op==="!") return +!x
  if (op==="not") return ~x>>>0
  if (op==="even") return 1-(x&1)
  const y=value(b,args)
  switch (op) {
    case "and": return (x&y)>>>0
    case "or": return (x|y)>>>0
    case "xor": return (x^y)>>>0
    case "shl": return (x<<y)>>>0
    case "add": return (x+y)>>>0
    case "sub": return (x-y)>>>0
    case "mul": return Math.imul(x,y)>>>0
    case "carry": return +(x+y>0xffffffff)
    case "lt": return +(x<y)
    case "eq": return +(x===y)
    default: throw Error("unknown term")
  }
}
function witness(fixture,words) {
  const n=fixture.arity
  const reference=parse(armModel(fixture.words.map(Number),n).result)
  let candidate
  try {candidate=parse(armModel(words,n).result)} catch {return null}
  const values=[0,1,2,3,31,65535,2147483647,2147483648,4294967295]
  let seed=0x219d01b9
  for (let i=0;i<145;i++) {
    const inputs=Array.from({length:n},(_,j)=>{
      if (i<81) return values[(j%2?Math.floor(i/9):i%9)]
      return seed=(Math.imul(seed,1664525)+1013904223)>>>0
    })
    const expected=value(reference,inputs),actual=value(candidate,inputs)
    if (expected!==actual) return {inputs,expected,actual}
  }
  return null
}
export {witness}
