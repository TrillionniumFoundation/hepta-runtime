// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {linux,windows,verifyLayout,interpret} from "./x86.mjs"
import {referenceText} from "./reference.mjs"
import {variable,literal,add,sub,budget,compare} from "../hia_portable_choice/polynomial.mjs"

function exercise(x64) {
  const ascii=s=>Uint8Array.from(s,c=>c.charCodeAt(0))
  const same=(x,y)=>x.length===y.length && x.every((b,i)=>b===y[i])
  const need=(ok,msg)=>{if(!ok)throw Error(msg)}
  const targets=[linux,windows]
  const symbol="registers"
  const make=(line,d)=>"HIAREG02 6 "+symbol+"\n"+line+"\n"+
    (d?"add.i w0 w"+d+" 0\n":"")+"ret\n"
  const call=(target,plan)=>x64(ascii(target+"\n"+plan),4096,1000000,4096)
  let tested=0
  function run(line,d,wanted) {
    const plan=make(line,d)
    for (const t of targets) {
      const result=call(t,plan)
      need(!result.rejected,line)
      const code=verifyLayout(result.bytes,t,symbol)
      need(same(code,referenceText(t,plan,symbol,6)),"encoding "+line)
      const {mul,charge}=budget()
      const {result:actual}=interpret(code,t,6,mul)
      need(compare(wanted,actual,6,charge).equal,"semantics "+line)
      tested++
    }
  }
  for (let d=0;d<6;d++) {
    for (let n=0;n<6;n++) {
      for (let m=0;m<6;m++) {
        const x=variable(n),y=variable(m),{mul}=budget()
        const args=" w"+d+" w"+n+" w"+m
        run("add"+args,d,add(x,y))
        run("sub"+args,d,sub(x,y))
        run("mul"+args,d,mul(x,y))
        for (let k=1;k<=3;k++)
          run("add.lsl"+args+" "+k,d,add(x,mul(y,literal(1<<k))))
      }
      for (const k of [0,127,128,4095])
        run("add.i w"+d+" w"+n+" "+k,d,add(variable(n),literal(k)))
    }
    for (const k of [0,65535,65536,1073741824]) run("lit w"+d+" "+k,d,literal(k))
  }
  const rejected=["add.lsl w0 w0 w1 4","add w6 w0 w1","lit w0 305419896",
    "sub w0 w6 w0","eor w1 w1 w2"]
  for (const t of targets) for (const line of rejected) need(call(t,make(line,0)).rejected,"unexpected "+line)
  const valid=make("mul w0 w0 w1",0)
  need(call("aarch64-unknown-linux-gnu",valid).rejected,"mixed target")
  need(x64(ascii(linux+"\n"+valid),4096,1000000,4095).rejected,"short workspace")
  need(call(linux,make("add w0 w0 w1\n".repeat(96).trimEnd(),0)).rejected,"word count")
  const five="HIAREG02 5 fifth\nsub w0 w4 w0\nret\n"
  const code=verifyLayout(call(windows,five).bytes,windows,"fifth")
  const {mul,charge}=budget()
  need(compare(sub(variable(4),variable(0)),interpret(code,windows,5,mul).result,5,charge).equal,"fifth")
  const faults=[
    ["stack offset",3,48],["extended register",0,0x45],["return",code.length-1,0x90]
  ]
  for (const [label,pos,value] of faults) {
    const mutant=code.slice()
    mutant[pos]=value
    let refused=false
    try {interpret(mutant,windows,5,mul)}
    catch {refused=true}
    need(refused,label)
  }
  return {instructionChecks:tested,fiveArguments:true,rejections:rejected.length*2+3,
    decoderFaults:faults.map(r=>r[0])}
}
export {exercise}
