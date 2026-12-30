// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {budget,literal,variable,add,sub,compare} from "./polynomial.mjs"
import {reference} from "../hia_portable_scalars/model.mjs"
import {targets} from "../hia_portable_objects/objects.mjs"
import {referenceObject} from "../hia_portable_objects/reference.mjs"

const requireThat = (ok,why) => { if (!ok) throw new RangeError(why) }
const same = (a,b) => a.length===b.length && a.every((v,i)=>b[i]===v)
const target = "aarch64-linux-android"

// scalarPipeline has already validated the exact Core wire and shapes.
// Narrow it here, recheck types and definitions, and bind the baseline bytes.
function specification(out,symbol) {
  const [f] = JSON.parse(String.fromCharCode(...out.core)).functions
  const [block] = f.blocks
  requireThat(f.name===symbol && out.name===symbol &&
    f.returns[0]==="u32" && f.params.length>=1 && f.params.length<=6,"scalar_domain")
  const names = new Set()
  function define({type,name}) {
    requireThat(type==="u32" && !names.has(name),"definition")
    names.add(name)
    return name
  }
  const params = f.params.map(define)
  const ops = []
  for (const op of block.ops) {
    requireThat(op.args.every(x=>names.has(x)),"operand")
    const dst = define(op.out[0])
    if (op.op==="const") ops.push([dst,"const",op.attrs.value])
    else ops.push([dst,op.op.split(".")[1],...op.args])
  }
  const [result] = block.term.values
  requireThat(names.has(result),"return")
  return {name:symbol,width:32,params,ops,result}
}

function baseline(out,symbol) {
  requireThat(out.target===target,"baseline_target")
  const spec = specification(out,symbol)
  const check = reference(spec)
  requireThat(out.frame===check.frame && ["bytes","packet","code"].every(k=>same(out[k],check[k])),
              "baseline_disagreement")
  return spec
}

function original(spec,mul) {
  const env = new Map(spec.params.map((x,i)=>[x,variable(i)]))
  for (const [dst,op,x,y] of spec.ops)
    env.set(dst,op==="const" ? literal(x) : ({add,sub,mul})[op](env.get(x),env.get(y)))
  return env.get(spec.result)
}

// Decode only the final W-register words. No access to the textual operands.
// No register carrying the stack pointer in any accepted encoding.
function decode(words,arity,mul) {
  requireThat(Number.isInteger(arity) && arity>=1 && arity<=6 && words.length>=1 &&
    words.length<=257 && words.at(-1)===0xd65f03c0,"return_word")
  const regs = Array.from({length:arity},(_,i)=>variable(i))
  const read = i => {
    if (i===31) return literal(0)
    requireThat(i<10 && regs[i]!==undefined,"unassigned")
    return regs[i]
  }
  const shift = (a,k) => mul(a,literal(1n<<BigInt(k)))
  for (const w of words.slice(0,-1)) {
    const d=w&31, n=w>>>5&31, m=w>>>16&31, k=w>>>10&31
    const fixed=(w&0xffe08000)>>>0, wide=(w&0xffc00000)>>>0
    const alias=(w&0xffe0fc00)>>>0
    const imm=BigInt(w>>>5&65535)
    let v
    if (wide===0x52800000 || wide===0x12800000) {
      requireThat((w>>>22&1)===0,"literal_shift")
      const value = imm << BigInt((w>>>21&1)*16)
      v = literal(wide===0x52800000 ? value : ~value)
    } else if (((w&0xffe00000)>>>0)===0x72a00000) {
      const low=read(d)
      requireThat(!low.size || (low.size===1 && low.has("")),"movk_register")
      v=literal((imm<<16n) | ((low.get("") ?? 0n)&65535n))
    } else if (wide===0x11000000 || wide===0x51000000) {
      requireThat(n!==31,"sp")
      v=(wide===0x11000000 ? add : sub)(read(n),literal(w>>>10&4095))
    } else if (fixed===0x0b000000 || fixed===0x4b000000) {
      v=(fixed===0x0b000000 ? add : sub)(read(n),shift(read(m),k))
    } else if (fixed===0x1b000000) {
      v=add(mul(read(n),read(m)),read(k))
    } else if (fixed===0x53000000 && m===(k+1)%32) {
      v=shift(read(n),31-k)
    } else if ((alias===0x2a000000 || alias===0x2a200000) && n===31) {
      v=alias===0x2a000000 ? read(m) : sub(literal(-1),read(m))
    } else throw new RangeError("unsupported_word")
    requireThat(d<10,"destination")
    regs[d]=v
  }
  return read(0)
}

// Accept only a trusted assembler and a validator for its baseline format.
function checkedChoice({assemble,validate,diagnose,build}) {
  return ({source,symbol,plan,objective,minimumSaving}) => {
    requireThat(["textBytes","objectBytes","baseline"].includes(objective) &&
      Number.isSafeInteger(minimumSaving) && minimumSaving>=0,"policy")
    const base = assemble(source,symbol)
    const target = base.target
    const platform = targets.indexOf(target)
    requireThat(platform>=0 && platform<=4,"baseline_target")
    const spec = validate(base,symbol)
    const receipt = {target,symbol,arity:spec.params.length,objective,minimumSaving,
      action:"KeepBaseline",base:{textBytes:base.code.length,objectBytes:base.bytes.length,frame:base.frame},
      artifactExecution:false,speedMeasured:false}
    const keep = reason => ({receipt:{...receipt,reason},bytes:base.bytes})
    if (objective==="baseline") return keep("explicit_baseline")
    try {
      if (typeof plan!=="string" || plan.length>4096 || /[^\x00-\x7f]/.test(plan)) return keep("plan_size")
      const diag=diagnose(plan)
      if (!diag.accepted) {
        receipt.diagnostic={code:diag.code,line:diag.line,byteColumn:diag.byteColumn,advice:diag.advice}
        return keep("invalid_plan")
      }
      const n=spec.params.length
      if (!plan.startsWith("HIAREG02 "+n+" "+symbol+"\n")) return keep("identity")
      const proposal=build(target,plan)
      if (proposal.rejected) return keep("object_rejected")
      const bytes=proposal.bytes
      const words=diag.words.map(Number)
      if (!same(bytes,referenceObject(platform,symbol,words))) return keep("object_disagreement")
      const offset=platform===2 || platform===3 ? 320 : 64
      const code=new DataView(bytes.buffer,bytes.byteOffset+offset,words.length*4)
      const actual=words.map((_,i)=>code.getUint32(4*i,true))
      const {mul,charge}=budget()
      const candidate=decode(actual,n,mul)
      receipt.candidate={words:diag.words,textBytes:code.byteLength,objectBytes:bytes.length}
      receipt.comparison=compare(original(spec,mul),candidate,n,charge)
      if (!receipt.comparison.equal) return keep("counterexample")
      receipt.saving=receipt.base[objective]-receipt.candidate[objective]
      if (receipt.saving<=0 || receipt.saving<minimumSaving) return keep("below_threshold")
      return {receipt:{...receipt,action:"SelectCandidate",reason:"equal_and_smaller"},bytes}
    } catch (e) {
      if (e instanceof RangeError && /^[a-z_]+$/.test(e.message)) return keep(e.message)
      return keep("inconclusive")
    }
  }
}

function chooser({scalar,diagnose,build}) {
  return checkedChoice({assemble:scalar.assemble,validate:baseline,diagnose,build})
}
export {chooser,decode,target,checkedChoice,specification}
