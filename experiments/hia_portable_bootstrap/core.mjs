// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Independent structural oracle for the numbered, single-result tools
// already admitted by threeBufferProgram. Preserve the decimal lexemes.
const list = s => s ? s.split(",") : []
const params = s => list(s).map(pair=>{
  const [name,type] = pair.split(":")
  return {name,type}
})
const edge = s => {
  const [,target,args] = /^(b\d+)\(([^()]*)\)$/.exec(s)
  return {target,args:list(args)}
}
const quote = text => text.replace(/"value":(\d+)(?=\})/g,'"value":"#$1"')
const unquote = text => text.replace(/"value":"#(\d+)"/g,'"value":$1')

function plan(source) {
  const [first,...lines] = source.split("\n")
  const [,schema,module] = first.split(" ")
  const functions = []
  let f,block
  for (const line of lines) {
    if (line.startsWith("fn ")) {
      const [,name,args,ret,effects,entry] =
        /^fn (f\d+)\(([^()]*)\) -> \((\w+)\) effects\(([^()]*)\) entry\((b\d+)\)$/.exec(line)
      f = {name,params:params(args),returns:[ret],effects:list(effects),entry,blocks:[]}
      functions.push(f)
    } else if (line.startsWith("block ")) {
      const [,id,args] = /^block (b\d+)\(([^()]*)\)$/.exec(line)
      block = {id,params:params(args),ops:[]}
      f.blocks.push(block)
    } else if (line.startsWith("  branch ")) {
      const [,cond,yes,no] = line.trim().split(" ")
      block.term = {op:"branch",cond,then:edge(yes),else:edge(no)}
    } else if (line.startsWith("  jump ")) {
      block.term = {op:"jump",...edge(line.slice(7))}
    } else if (line.startsWith("  ret(")) {
      block.term = {op:"ret",values:[line.slice(6,-1)]}
    } else if (line.startsWith("  ")) {
      const [,target,op,operands,attrs] = /^  (\S+) = ([\w.]+)\(([^()]*)\)(?: (\{.*\}))?$/.exec(line)
      const data = JSON.parse(quote(attrs || "{}"))
      block.ops.push({out:target==="_"?[]:params(target),op,args:list(operands),attrs:data})
    } else if (line && line!=="end") throw Error("unexpected line")
  }
  return {schema,module,functions}
}

function wire(doc) {
  return unquote(JSON.stringify(doc))
}

function counts(doc) {
  const blocks = doc.functions.flatMap(f=>f.blocks)
  return {functions:doc.functions.length,blocks:blocks.length,ops:blocks.reduce((n,b)=>n+b.ops.length,0)}
}

export {plan,wire,counts,quote}
