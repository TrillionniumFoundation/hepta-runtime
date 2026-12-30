// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Small interpreter for trusted HIA tools, never for an agent's proposal.
function threeBufferProgram(source) {
  const invariant = (test, reason = "unsupported tool source") => {
    if (!test) throw new TypeError(reason)
  }
  const widths = new Map([["u8",8],["u32",32],["u64",64],["usize",64]])
  const numbers = new Set(widths.keys())
  const types = new Set([...numbers, "bool", "readbuf", "mutbuf"])
  const functions = new Map()
  const variable = /^v(?:0|[1-9]\d{0,3})$/
  const fields = s => s === "" ? [] : s.split(",")
  const match = (re, s) => {
    const m = re.exec(s)
    invariant(m !== null, "unsupported grammar "+s.slice(0,100))
    return m.slice(1)
  }
  const params = src => {
    const seen = new Set()
    return fields(src).map(item => {
      const [key, ty, ...extra] = item.split(":")
      invariant(!extra.length && variable.test(key) && !seen.has(key) && types.has(ty))
      seen.add(key)
      return [key, ty]
    })
  }
  const edge = str => {
    const [id, actual] = match(/^(b\d+)\(([^()]*)\)$/, str)
    return {id, args: fields(actual)}
  }
  invariant(typeof source === "string" && source.length > 0 && source.length <= 1048576)
  const lines = source.split("\n")
  invariant(/^hia-asm\.v1 hepta\.hia\.program\.v[89] [A-Za-z][A-Za-z0-9_]*$/.test(lines.shift()) && lines.pop() === "")
  let fn = null, block = null
  for (const line of lines) {
    if (line.startsWith("fn ")) {
      const [name, args, result] = match(/^fn (f\d+)\(([^()]*)\) -> \((u32|u64)\) effects\(read,write,trap\) entry\(b0\)$/, line)
      invariant(fn === null && !functions.has(name))
      fn = {name, params: params(args), result, blocks: new Map()}
      functions.set(name, fn)
    } else if (line.startsWith("block ")) {
      const [id, args] = match(/^block (b\d+)\(([^()]*)\)$/, line)
      invariant(fn && !fn.blocks.has(id) && (!block || block.term))
      block = {params: params(args), ops: [], term: null}
      fn.blocks.set(id, block)
    } else if (line === "end") {
      invariant(fn && block && block.term)
      fn = block = null
    } else {
      invariant(block && !block.term)
      if (line.startsWith("  branch ")) {
        const [test, yes, no] = match(/^  branch (v\d+) (\S+) (\S+)$/,line)
        block.term = {test, edges: [edge(yes),edge(no)]}
      } else if (line.startsWith("  jump ")) {
        block.term = {edges: [edge(line.slice(7))]}
      } else if (line.startsWith("  ret(")) {
        block.term = {result: match(/^  ret\((v\d+)\)$/, line)[0]}
      } else {
        const [out, code, args, attr] = match(/^  (\S+) = ([a-z0-9._]+)\(([^()]*)\)(?: (\{.*\}))?$/,line)
        const dest = out === "_" ? [null,null] : params(out)[0]
        invariant(dest && !out.includes(","))
        const op = {dst: dest[0], ty: dest[1], code, args: fields(args)}
        if (code === "const" && op.ty === "bool") {
          const [b] = match(/^\{"value":(true|false)\}$/,attr || "")
          op.literal = b === "true"
        } else if (code === "const") {
          const [literal] = match(/^\{"value":(0|[1-9]\d{0,19})\}$/, attr || "")
          op.literal = BigInt(literal)
        } else if (code === "call") {
          op.callee = match(/^\{"function":"(f\d+)"\}$/, attr || "")[0]
        } else if (code === "int.cast") {
          invariant(attr === '{"mode":"wrap"}')
        } else invariant(!attr)
        block.ops.push(op)
      }
    }
  }
  invariant(fn === null && functions.has("f0"))
  const start = functions.get("f0")
  invariant(start.params.map(p => p[1]).join() === "readbuf,mutbuf,mutbuf" && start.result === "u32")
  const cast = (x, ty) => BigInt.asUintN(widths.get(ty), x)
  const buffer = ty => ty === "readbuf" || ty === "mutbuf"
  const arithmetic = new Map([
    ["int.add.wrap", (a,b) => a+b], ["int.sub.wrap", (a,b) => a-b],
    ["int.mul.wrap", (a,b) => a*b], ["bit.and", (a,b) => a&b], ["bit.or", (a,b) => a|b], ["bit.xor", (a,b) => a^b]
  ])
  const compare = new Map([
    ["compare.eq", (a,b) => a===b], ["compare.ne", (a,b) => a!==b],
    ["compare.gt", (a,b) => a>b], ["compare.ge", (a,b) => a>=b],
    ["compare.lt", (a,b) => a<b], ["compare.le", (a,b) => a<=b]
  ])
  function validate(op, args) {
    const {code,ty} = op
    const [a] = args
    const exact = (...x) => x.length === args.length && x.every((item,i) => args[i] === item)
    if (code === "const" && ty === "bool") return exact() && typeof op.literal === "boolean"
    if (code === "const") return exact() && numbers.has(ty) && cast(op.literal,ty) === op.literal
    if (code === "int.cast") return args.length === 1 && numbers.has(a) && numbers.has(ty)
    if (code === "call") {
      const callee = functions.get(op.callee)
      return callee && ty === callee.result && exact(...callee.params.map(p => p[1]))
    }
    if (code === "buffer.len") return exact(a) && buffer(a) && ty === "usize"
    if (code === "buffer.load" || code === "buffer.load.u64.le")
      return exact(a,"usize") && buffer(a) && ty === (code === "buffer.load" ? "u8" : "u64")
    if (code === "buffer.store") return ty === null && exact("mutbuf","usize","u8")
    if (code === "buffer.fill_range") return ty === null && exact("mutbuf","usize","usize","u8")
    if (code === "buffer.store.u64.le") return ty === null && exact("mutbuf","usize","u64")
    if (code === "select") return exact("bool",ty,ty) && (numbers.has(ty) || ty === "bool")
    if (code === "bool.or" || code === "bool.and") return exact("bool","bool") && ty === "bool"
    if (arithmetic.has(code) || code === "int.shl.checked" || code === "int.shr.checked")
      return numbers.has(ty) && exact(ty,ty)
    return compare.has(code) && ty === "bool" && (numbers.has(a) || a === "bool" && (code === "compare.eq" || code === "compare.ne")) && exact(a,a)
  }
  for (const f of functions.values()) {
    const entry = f.blocks.get("b0")
    invariant(entry && JSON.stringify(entry.params) === JSON.stringify(f.params))
    for (const bb of f.blocks.values()) {
      const env = new Map(bb.params)
      const use = id => {
        invariant(env.has(id), "out-of-scope operand")
        return env.get(id)
      }
      for (const op of bb.ops) {
        invariant(validate(op,op.args.map(use)), "invalid types or operation " + op.code)
        if (op.dst !== null) {
          invariant(!env.has(op.dst))
          env.set(op.dst,op.ty)
        }
      }
      const term = bb.term
      if (term.result) invariant(use(term.result) === f.result)
      else {
        if (term.test) invariant(use(term.test) === "bool")
        for (const e of term.edges) {
          const dest = f.blocks.get(e.id)
          invariant(dest && dest.params.length === e.args.length)
          invariant(e.args.every((v,i) => use(v) === dest.params[i][1]))
        }
      }
    }
  }
  // Optional snapshots continue a trusted three-buffer tool in full-result mode.
  // Input, output and workspace are disjoint in the tool even for aliased seeds.
  return function run(input, capacity = 4096, budget = 1000000, workSize = 0, full = false,
                      previousOut = undefined, previousWork = undefined) {
    invariant(input instanceof Uint8Array && input.length <= 8388608, "input size")
    invariant(Number.isInteger(capacity) && capacity >= 0 && capacity <= 8388608, "output size")
    invariant(Number.isInteger(budget) && budget > 0 && budget <= 100000000, "step limit")
    invariant(Number.isInteger(workSize) && workSize >= 0 && workSize <= 8388608, "workspace size")
    const seeded = previousOut !== undefined || previousWork !== undefined
    invariant(!seeded || full === true, "snapshots require full mode")
    invariant(previousOut === undefined || (previousOut instanceof Uint8Array &&
              previousOut.length === capacity), "output snapshot")
    invariant(previousWork === undefined || (previousWork instanceof Uint8Array &&
              previousWork.length === workSize), "workspace snapshot")
    const work = new Uint8Array(workSize)
    const out = new Uint8Array(capacity)
    if (previousOut !== undefined) out.set(previousOut)
    if (previousWork !== undefined) work.set(previousWork)
    let left = budget
    const spend = () => invariant(--left >= 0, "step limit")
    function call(name, params, depth) {
      invariant(depth < 64, "call depth")
      const f = functions.get(name)
      let id = "b0"
      for (;;) {
        spend()
        const bb = f.blocks.get(id)
        const env = new Map(bb.params.map(([v],i) => [v,params[i]]))
        const get = x => env.get(x)
        for (const op of bb.ops) {
          spend()
          const {code, ty} = op
          const args = op.args.map(get)
          const [a,b,c] = args
          let v
          if (arithmetic.has(code)) v = cast(arithmetic.get(code)(a,b),ty)
          else if (compare.has(code)) v = compare.get(code)(a,b)
          else switch (code) {
            case "const": v = op.literal; break
            case "call": v = call(op.callee,args,depth+1); break
            case "int.cast": v = cast(a,ty); break
            case "select": v = a ? b : c; break
            case "bool.or": v = a || b; break
            case "bool.and": v = a && b; break
            case "int.shl.checked":
            case "int.shr.checked":
              invariant(b < BigInt(widths.get(ty)), "shift")
              v = code === "int.shl.checked" ? cast(a << b,ty) : a >> b
              break
            case "buffer.len": v = BigInt(a.byteLength); break
            case "buffer.load": v = BigInt(a.getUint8(Number(b))); break
            case "buffer.load.u64.le": v = a.getBigUint64(Number(b),true); break
            case "buffer.store": a.setUint8(Number(b),Number(c)); break
            case "buffer.fill_range":
              invariant(b+c <= BigInt(a.byteLength), "fill range")
              new Uint8Array(a.buffer,a.byteOffset+Number(b),Number(c)).fill(Number(args[3]))
              break
            case "buffer.store.u64.le": a.setBigUint64(Number(b),c,true); break
            default: throw new TypeError("operation")
          }
          if (op.dst !== null) env.set(op.dst,v)
        }
        const term = bb.term
        if (term.result) return get(term.result)
        const target = term.edges[term.test && !get(term.test) ? 1 : 0]
        id = target.id
        params = target.args.map(get)
      }
    }
    const n = Number(call("f0",[new DataView(input.buffer,input.byteOffset,input.length),
                               new DataView(out.buffer),new DataView(work.buffer)],0))
    if (full) return {n,out,work,steps:budget-left}
    const rejected = n === 0xffffffff
    invariant(rejected || n <= capacity,"reply length")
    return {rejected, steps: budget-left, bytes: out.slice(0,rejected ? 0 : n)}
  }
}

const messages = [["accepted","The HIA diagnostic accepted the plan. Verify its object and source separately."],
  ["size","Use 17 to 4096 ASCII bytes including LF after ret."],
  ["dialect","Begin with HIAREG02 followed by one space."],
  ["arity","Use an arity from 1 to 6 and one space before the export name."],
  ["symbol","Start with an ASCII letter. Continue with letters, digits or underscores."],
  ["header_end","Use a 1 to 63 byte export name followed by LF."],
  ["return","End with the single line ret followed by LF."],
  ["budget","Use at most 128 instructions before ret."],
  ["mnemonic_format","Use one instruction name, at most seven bytes, then a space."],
  ["unknown_operation","Use an operation from the leaf.operations list."],
  ["operand","Use a single space and a W register such as w0."],
  ["register","Only w0 through w9 are available."],
  ["undefined","Read an argument or a previously written register."],
  ["immediate","Supply an unsigned decimal immediate after a single space."],
  ["decimal","Use at most ten decimal digits with no sign or suffix."],
  ["leading_zero","Remove leading zeros. Write zero as 0."],
  ["u32","Use a value from 0 to 4294967295."],
  ["line_end","End this instruction with LF immediately after its last operand."],
  ["imm12","Use 0 to 4095 or put the full constant in a spare register with lit."],
  ["imm5","Use 0 to 31 for an immediate shift."],
  ["condition","Use cmp before an unsigned comparison. tst.1 supplies eq and ne only."],
  ["missing_return","Finish with ret followed by LF."]]

function ascii(s) {
  if (typeof s !== "string" || s.length > 16384 || /[^\x00-\x7f]/.test(s)) throw new TypeError("ASCII input")
  return Uint8Array.from(s, ch => ch.charCodeAt(0))
}

function portableTools(diagnosticSource, trialSource) {
  const explain = threeBufferProgram(diagnosticSource)
  const trial = threeBufferProgram(trialSource)

  function diagnose(plan) {
    const {bytes, rejected, steps} = explain(ascii(plan))
    if (rejected || bytes.length < 56 || String.fromCharCode(...bytes.slice(0,8)) !== "HIADIAG2")
      throw new Error("diagnostic protocol")
    const view = new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength)
    const [id,offset,completed,mask,flag] = [1,2,3,4,5].map(i => Number(view.getBigUint64(8*i,true)))
    const detail = view.getBigUint64(48,true)
    if (id >= messages.length || mask >= 1024 || flag > 2 || completed > 128 || offset > plan.length ||
        bytes.length !== (id ? 56 : 56 + Number(detail)) || bytes.length % 4) throw new Error("diagnostic output")
    const [code,advice] = messages[id]
    const result = {accepted:id === 0, id, code, advice, steps, completed, defined:[], flags:["none","tst.1","cmp"][flag],
                    artifactExecution:false, sourceEquivalence:false}
    for (let i = 0; i < 10; i++) if ((1<<i) & mask) result.defined.push("w"+i)
    if (id) {
      const before = plan.slice(0,offset)
      result.byteOffset = offset
      result.line = before.split("\n").length
      result.byteColumn = offset - before.lastIndexOf("\n")
      if (id === 12) result.register = "w"+detail
      if (id === 18 || id === 19) result.immediate = Number(detail)
    } else {
      result.words = []
      for (let j = 56; j < bytes.length; j += 4)
        result.words.push("0x"+view.getUint32(j,true).toString(16).padStart(8,"0"))
    }
    return result
  }

  function count(wire) {
    const {rejected, bytes, steps} = trial(wire,152)
    if (rejected) return {accepted:false,steps}
    if (bytes.length !== 152 || String.fromCharCode(...bytes.slice(0,8)) !== "HIAWIN01")
      throw new Error("trial protocol")
    const view = new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength)
    const word = i => Number(view.getBigUint64(i*8,true))
    return {accepted:true, steps, margin:word(1), groupMask:word(2), counts:Array.from({length:16},(_,i) => word(i+3))}
  }
  return {diagnose, count}
}

export {threeBufferProgram,portableTools}
