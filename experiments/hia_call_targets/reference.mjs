// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Independent spelling-to-bytes oracle. The HIA backend consumes the original
// plan through the pinned parser instead. This oracle never supplies output.
import {linux,windows} from "./x86.mjs"

function referenceText(target,plan,symbol,arity) {
  const check=ok=>{if (!ok) throw Error("reference domain")}
  check(target===linux || target===windows)
  const win=target===windows, map=win?[1,2,8,9,10,11]:[7,6,2,1,8,9]
  const reg=name=>{check(/^w[0-5]$/.test(name));return map[Number(name[1])]}
  const out=[]
  const imm32=x=>out.push(x&255,x>>>8&255,x>>>16&255,x>>>24)
  function rex(r,b,x=0) {
    const code=64+4*Number(r>=8)+2*Number(x>=8)+Number(b>=8)
    if (code!==64) out.push(code)
  }
  function rr(opcode,r,b) {
    rex(r,b)
    if (opcode===175) out.push(15)
    out.push(opcode,192+8*(r%8)+b%8)
  }
  function copy(to,from) {
    if (to!==from) rr(137,from,to)
  }
  if (win && arity>=5) out.push(68,139,84,36,40)
  if (win && arity>=6) out.push(68,139,92,36,48)
  const lines=plan.split("\n")
  check(lines.shift()==="HIAREG02 "+arity+" "+symbol && lines.pop()==="" && lines.pop()==="ret")
  for (const line of lines) {
    const [op,a,b,c,k,...rest]=line.split(" ")
    check(!rest.length)
    const dst=reg(a)
    if (op==="lit") {
      const value=Number(b)
      check(c===undefined && Number.isInteger(value) && value>=0 && value<=0xffffffff)
      rex(0,dst)
      out.push(184+dst%8)
      imm32(value)
      continue
    }
    const left=reg(b)
    if (op==="add.i") {
      const x=Number(c)
      check(Number.isInteger(x) && x>=0 && x<=4095 && k===undefined)
      copy(dst,left)
      rr(x<=127?131:129,0,dst)
      if (x<=127) out.push(x)
      else imm32(x)
      continue
    }
    const right=reg(c)
    if (op==="add" || op==="add.lsl") {
      const shift=op==="add"?0:Number(k)
      check(Number.isInteger(shift) && shift>=0 && shift<=3)
      if (!shift && (dst===left || dst===right)) rr(1,dst===left?right:left,dst)
      else {
        rex(dst,left,right)
        out.push(141,4+8*(dst%8),64*shift+8*(right%8)+left%8)
      }
    } else if (op==="mul") {
      if (dst!==right) {copy(dst,left);rr(175,dst,right)}
      else rr(175,dst,left)
    } else if (op==="sub") {
      const temp=dst===right && left!==right?0:dst
      copy(temp,left)
      rr(41,right,temp)
      copy(dst,temp)
    } else throw Error("reference opcode")
  }
  copy(0,map[0])
  out.push(195)
  return Uint8Array.from(out)
}
export {referenceText}
