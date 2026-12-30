// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Only the pinned frontend, already checked against the structural oracle.
// h202 renders the assembly, with a fresh arena for every function group.
function groups(core,quote,wire) {
  const document = JSON.parse(quote(core))
  if (wire(document)!==core) throw Error("lossless parse")
  const result = []
  let functions = []
  const finish = () => {
    const fragment = wire({...document,functions})
    if (!functions.length || fragment.length>78000) throw Error("group size")
    result.push({fragment,from:functions[0].name,through:functions[functions.length-1].name})
    functions = []
  }
  for (const item of document.functions) {
    if (wire({...document,functions:[...functions,item]}).length>78000) finish()
    functions.push(item)
  }
  finish()
  if (result.length>16) throw Error("group count")
  return result
}

const ascii = s => {
  if (typeof s!=="string" || /[^\x00-\x7f]/.test(s)) throw Error("ascii")
  return Uint8Array.from(s,x=>x.charCodeAt(0))
}
function decode(raw) {
  let text = ""
  for (let i=0;i<raw.length;i+=8192) text += String.fromCharCode(...raw.subarray(i,i+8192))
  return text
}
function render(tool,fragment) {
  const size = 4194304
  const work = new Uint8Array(size)
  const view = new DataView(work.buffer)
  view.setBigUint64(48,65536n,true)
  view.setBigUint64(56,128n,true)
  const result = tool(ascii(fragment),size,100000000,size,true,undefined,work)
  const {n,steps} = result
  if (n<1 || n>1048576) throw Error("renderer "+n)
  return {steps,text:decode(result.out.subarray(0,n))}
}

function join(parts) {
  const head = parts[0].slice(0,parts[0].indexOf("\n")+1)
  if (!head.startsWith("hia-asm.v1 ") || !parts.every(s=>s.startsWith(head) && s.endsWith("end\n")))
    throw Error("group envelope")
  return head+parts.map(s=>s.slice(head.length)).join("")
}

export {groups,render,join,ascii,decode}
