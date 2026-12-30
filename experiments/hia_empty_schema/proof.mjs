// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Bounded static proof only for the pinned schema helper f1.
// f14 and f11 are deliberately over-approximated. We only reason about
// normal returns. Traps, host calls and memory safety are outside this check.
import {need} from "../hia_arm64_portable_inputs/fixtures.mjs"

const words = x => x ? x.split(",") : []
const max64 = (1n << 64n)-1n
const unknown = Symbol("any value")
const input = Symbol("readbuf")
const work = Symbol("mutbuf")
const size = Symbol("size")
const last = Symbol("size-1")

function parse(source, name) {
  const header = "\nfn "+name+"("
  const [before,after,...rest] = source.split(header)
  need(before && after && !rest.length, "one function "+name)
  const fn = after.split("\nend")[0].split("\nblock ")
  need(fn.shift().endsWith("entry(b0)"), "entry")
  const blocks = new Map()
  for (const raw of fn) {
    const lines = raw.split("\n").map(s=>s.trim())
    const [,id,params] = lines.shift().match(/^(b\d+)\(([^)]*)\)$/)
    const term = lines.pop()
    const ops = lines.map(line => {
      const [,reg,ty,code,list,attr] = line.match(/^(v\d+):(\w+) = ([\w.]+)\(([^)]*)\)(?: (.*))?$/)
      return {reg,ty,code,args:words(list),attr}
    })
    need(!blocks.has(id),"duplicate block")
    blocks.set(id,{params:words(params).map(s=>s.split(":")[0]),ops,term})
  }
  return blocks
}

function literal(source,name) {
  const blocks = parse(source,name), {ops,term} = blocks.get("b0")
  need(blocks.size===1 && ops.length===1 && ops[0].code==="const" &&
       !ops[0].args.length && term==="ret("+ops[0].reg+")", "literal "+name)
  return BigInt(ops[0].attr.match(/^\{"value":(\d+)\}$/)[1])
}

export function proof(source) {
  const zeroes = new Map(["f6","f48"].map(f=>[f,literal(source,f)]))
  need([...zeroes.values()].every(x=>x===0n), "zero-field schema")
  const blocks = parse(source,"f1")
  function analyze(lo,hi) {
    const outcomes = new Set(), visited = new Set()
    let calls=0
    function walk(id,params) {
      need(++calls<=256, "control-flow bound")
      visited.add(id)
      const block = blocks.get(id)
      need(params.length===block.params.length, "block arity")
      const vars = new Map(block.params.map((key,i)=>[key,params[i]]))
      const get = k => {
        need(vars.has(k), "unknown register "+k)
        return vars.get(k)
      }
      function op({code,args,attr,ty}) {
        const [a,b,c] = args.map(get)
        if (code==="const") return BigInt(attr.match(/^\{"value":(\d+)\}$/)[1])
        if (code==="buffer.len" && a===input) return size
        if (code==="int.sub.wrap" && a===size && b===1n) return last
        if (code==="buffer.load" && a===input) return unknown
        if (code==="int.cast") return a===size && ty==="u64" ? size : unknown
        if (code==="call") {
          const fn = JSON.parse(attr).function
          if (zeroes.has(fn)) return zeroes.get(fn)
          need(fn==="f11" || fn==="f14", "unknown callee "+fn)
          return unknown
        }
        if (code==="select") return a===unknown ? (b===c ? b : unknown) : a ? b : c
        if (code.startsWith("compare.")) {
          if (a===unknown || b===unknown) return unknown
          if (typeof a==="bigint" && b===last && lo===hi) {
            if (code==="compare.ne") return a!==hi-1n
            if (code==="compare.lt") return a<hi-1n
          }
          if (typeof a==="bigint" && b===last && code==="compare.lt") {
            if (a < lo-1n) return true
            if (a >= hi-1n) return false
          }
          if (typeof a==="bigint" && typeof b==="bigint") {
            if (code==="compare.eq") return a===b
            if (code==="compare.ne") return a!==b
          }
          return unknown
        }
        throw new Error("unmodeled reachable operation "+code)
      }
      for (const item of block.ops) vars.set(item.reg,op(item))
      const term = block.term
      if (term.startsWith("ret(")) {
        const v = get(term.match(/^ret\((v\d+)\)$/)[1])
        need(typeof v==="bigint","unresolved return")
        outcomes.add(String(v))
        return
      }
      const edges = [...term.matchAll(/(b\d+)\(([^)]*)\)/g)]
      const follow = ([,next,names]) => walk(next,words(names).map(get))
      if (term.startsWith("jump ")) {
        need(edges.length===1,"jump")
        return follow(edges[0])
      }
      const test = get(term.match(/^branch (v\d+) /)[1])
      need(edges.length===2 && (test===unknown || typeof test==="boolean"),"condition")
      if (test!==false) follow(edges[0])
      if (test!==true) follow(edges[1])
    }
    walk("b0",[input,work])
    return {minBytes:String(lo),maxBytes:String(hi),blocks:[...visited],returns:[...outcomes].sort()}
  }
  const exact = analyze(26n,26n), longer = analyze(27n,max64)
  need(exact.returns.join()==="0", "two bytes")
  need(longer.returns.join()===[String(max64),"200"].join(), "member is never accepted")
  return {helper:"f1",exact,longer}
}
