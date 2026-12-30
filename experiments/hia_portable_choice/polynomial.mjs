// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Sparse unsigned polynomial arithmetic and exact finite differences.
// Keys are sorted argument indices, with repetition for powers.
const residue = x => BigInt.asUintN(32,x)
const degree = 48
const terms = 1024
const fail = reason => { throw new RangeError(reason) }
const addTerm = (p,k,c) => {
  c = residue(c+(p.get(k) ?? 0n))
  if (c) p.set(k,c)
  else p.delete(k)
  if (p.size > terms || k.length > degree) fail("expression_limit")
}
const literal = x => {
  const p = new Map()
  addTerm(p,"",BigInt(x))
  return p
}
const variable = i => new Map([[String(i),1n]])
function add(a,b,sign=1n) {
  const p = new Map(a)
  for (const [k,v] of b) addTerm(p,k,sign*v)
  return p
}
const sub = (a,b) => add(a,b,-1n)

function budget() {
  let available = 200000
  const charge = n => { if ((available -= n) < 0) fail("work_limit") }
  function mul(a,b) {
    charge(a.size*b.size)
    const p = new Map()
    for (const [x,u] of a) for (const [y,v] of b)
      addTerm(p,(x+y).split("").sort().join(""),u*v)
    return p
  }
  return {charge,mul}
}

// x^d = sum_j c[d][j] choose(x,j). Multiplication by x maps choose(x,j)
// to j choose(x,j) + (j+1) choose(x,j+1). No modular division.
const c = [[1n]]
for (let d=1;d<=degree;d++) {
  const prev = c[d-1]
  c.push(Array.from({length:d+1},(_,j) =>
    residue(BigInt(j)*((prev[j] ?? 0n)+(prev[j-1] ?? 0n)))))
}

function differences(p,n,charge) {
  for (let i=0;i<n;i++) {
    const v = String(i), q = new Map()
    for (const [key,a] of p) {
      const start = key.indexOf(v)
      if (start < 0) { addTerm(q,key,a); continue }
      const end = key.lastIndexOf(v)+1
      const count = end-start
      charge(count)
      for (let j=1;j<=count;j++) if (c[count][j])
        addTerm(q,key.slice(0,start+j)+key.slice(end),a*c[count][j])
    }
    p = q
  }
  return p
}

function evaluate(p,values) {
  let z = 0n
  for (const [key,a] of p) {
    let term = a
    for (const i of key) term = residue(term*BigInt(values[i]))
    z = residue(z+term)
  }
  return Number(z)
}

// A least total degree unequal binomial coefficient supplies a witness.
// At its index all larger or incomparable basis terms vanish.
function compare(a,b,n,charge) {
  const p = sub(a,b)
  const changes = differences(p,n,charge)
  if (!changes.size) return {equal:true,basis:p.size ? "binomial" : "monomial"}
  let best
  for (const k of changes.keys())
    if (best === undefined || k.length < best.length || (k.length === best.length && k < best)) best=k
  const inputs = Array(n).fill(0)
  for (const i of best) inputs[i]++
  const expected = evaluate(a,inputs), observed = evaluate(b,inputs)
  if (residue(BigInt(expected)-BigInt(observed)) !== changes.get(best)) fail("witness_check")
  return {equal:false,counterexample:{inputs,expected,observed}}
}

export {budget,literal,variable,add,sub,compare,evaluate}
