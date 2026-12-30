// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Specialised interpreter for the pinned assembly_renderer.hepta vocabulary.
// No generated JavaScript, external calls, executable objects or JIT API.
const kinds = [
  "const","call","int.cast","int.add.wrap","int.sub.wrap","int.mul.wrap",
  "bit.and","bit.or","bit.xor","int.shl.checked","int.shr.checked",
  "compare.eq","compare.ne","compare.gt","compare.ge","compare.lt","compare.le",
  "bool.or","bool.and","select","buffer.len","buffer.load","buffer.store"
]
const widths = {u8:8,u32:32,usize:64,u64:64}
const byte = Array.from({length:256},(_,i)=>BigInt(i))
const hardLimit = 600000000
function requireStep(ok,why) {
  if (!ok) throw new TypeError(why)
}

function linearize(doc) {
  const names = new Map(doc.functions.map((f,i)=>[f.name,i]))
  return doc.functions.map(fn=>{
    const blocks = new Map(fn.blocks.map((b,i)=>[b.id,i]))
    requireStep(blocks.get(fn.entry)===0,"entry block")
    return fn.blocks.map(b=>{
      const slots = new Map(b.params.map((v,i)=>[v.name,i]))
      const lookup = name => {
        requireStep(slots.has(name),"operand")
        return slots.get(name)
      }
      const ops = b.ops.map(item=>{
        const id = kinds.indexOf(item.op)
        const args = item.args.map(lookup)
        const dst = item.out.length ? slots.size : -1
        const width = dst<0 ? 0 : widths[item.out[0].type] || 0
        requireStep(id>=0 && (id<3 || id>10 || width===64),"opcode")
        if (dst>=0) slots.set(item.out[0].name,dst)
        const value = item.attrs.value
        const k = typeof value==="string" ? BigInt(value.slice(1)) : value
        return {id,args,dst,width,k,fn:names.get(item.attrs.function),
                a:args[0]||0,b:args[1]||0,c:args[2]||0}
      })
      requireStep(slots.size<=64,"slot bound")
      const dest = t => ({id:blocks.get(t.target),args:t.args.map(lookup)})
      const term = b.term
      const test = term.op==="branch" ? lookup(term.cond) : -1
      const result = term.op==="ret" ? lookup(term.values[0]) : -1
      const yes = result>=0 ? null : dest(test<0 ? term : term.then)
      const no = test<0 ? null : dest(term.else)
      return {ops,test,result,yes,no}
    })
  })
}

function renderer(source,threeBufferProgram,plan) {
  // Fixed source is validated by the unchanged shared interpreter.
  const reference = threeBufferProgram(source)
  const doc = plan(source)
  requireStep(doc.module==="assembly_renderer" && doc.functions.length===40 &&
              doc.functions[0].name==="f0","renderer only")
  const functions = linearize(doc)
  function run(input,size,seed,budget) {
    const bound = n => Number.isInteger(n) && n>=0 && n<=8388608
    requireStep(input instanceof Uint8Array && bound(input.length) &&
                seed instanceof Uint8Array && bound(seed.length) && bound(size),"buffer")
    requireStep(Number.isInteger(budget) && budget>0 && budget<=hardLimit,"budget")
    const out = new Uint8Array(size), work = new Uint8Array(seed)
    const levels = Array.from({length:64},()=>[new Array(64),new Array(64)])
    let left = budget
    function call(index,depth) {
      const fn = functions[index]
      const level = levels[depth]
      let x = level[0], y = level[1], id = 0
      for (;;) {
        const block = fn[id]
        // Charge a block and every operation before any of its effects.
        left -= 1 + block.ops.length
        requireStep(left>=0,"step limit")
        for (let j=0;j<block.ops.length;j++) {
          const row = block.ops[j], a = x[row.a], b = x[row.b]
          let v
          switch (row.id) {
            case 0: v = row.k; break
            case 1: {
              requireStep(depth<63,"call depth")
              const args = levels[depth+1][0]
              for (let i=0;i<row.args.length;i++) args[i] = x[row.args[i]]
              v = call(row.fn,depth+1)
              break
            }
            case 2: v = BigInt.asUintN(row.width,a); break
            case 3: v = BigInt.asUintN(64,a+b); break
            case 4: v = BigInt.asUintN(64,a-b); break
            case 5: v = BigInt.asUintN(64,a*b); break
            case 6: v = a&b; break
            case 7: v = a|b; break
            case 8: v = a^b; break
            case 9:
            case 10:
              requireStep(b<64n,"shift")
              v = row.id===9 ? BigInt.asUintN(64,a<<b) : a>>b
              break
            case 11: v = a===b; break
            case 12: v = a!==b; break
            case 13: v = a>b; break
            case 14: v = a>=b; break
            case 15: v = a<b; break
            case 16: v = a<=b; break
            case 17: v = a||b; break
            case 18: v = a&&b; break
            case 19: v = a ? b : x[row.c]; break
            case 20: v = BigInt(a.length); break
            case 21:
              requireStep(b<a.length,"load")
              v = byte[a[Number(b)]]
              break
            case 22:
              requireStep(b<a.length,"store")
              a[Number(b)] = Number(x[row.c])
              break
            default: throw Error("instruction")
          }
          if (row.dst!==-1) x[row.dst] = v
        }
        if (block.result>=0) return x[block.result]
        const to = block.test<0 || x[block.test] ? block.yes : block.no
        for (let i=0;i<to.args.length;i++) y[i] = x[to.args[i]]
        const old = x
        x = y
        y = old
        id = to.id
      }
    }
    const entry = levels[0][0]
    entry[0] = input
    entry[1] = out
    entry[2] = work
    const n = Number(call(0,0))
    return {n,out,work,steps:budget-left}
  }
  return {run,reference}
}

export {renderer,hardLimit}
