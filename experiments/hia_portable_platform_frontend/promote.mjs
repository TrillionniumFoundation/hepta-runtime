// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {need} from "../hia_portable_platform/elf.mjs"

// The version module has one named function. Preserve every token outside
// its declared symbols, including literal attributes and opcode components.
function numbered(src) {
  const names = new Map([["promote","f0"]])
  let blocks=0, vars=0
  for (const [,id] of src.matchAll(/^block (\w+)\(/gm)) {
    need(!names.has(id),"duplicate block")
    names.set(id,"b"+blocks++)
  }
  for (const [,id] of src.matchAll(/\b(\w+):(?:bool|readbuf|mutbuf|usize|u\d+)\b/g)) {
    if (!names.has(id)) names.set(id,"v"+vars++)
  }
  const undo = new Map([...names].map(([k,v])=>[v,k]))
  const apply = (body,map)=>body.replace(/(?<![."])\b[A-Za-z_]\w*\b/g,token=>map.get(token)??token)
  const result = apply(src,names)
  need(blocks===10 && vars>60 && names.size===undo.size && apply(result,undo)===src,
       "reversible version names")
  return result
}

export {numbered}
