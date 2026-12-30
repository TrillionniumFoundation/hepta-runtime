// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Adapted from ../hia_arm64_portable/portable.mjs at 00beba8e.
// Its parser, block and type checks and interpreter are specialized for the
// pinned v8 fixtures here. Test code only. Never run candidate programs.
export function threeBufferProgram(source, profile = "packing") {
  const invariant = (test, reason = "unsupported tool source") => {
    if (!test) throw new TypeError(reason)
  }
  const message = profile === "message"
  const weights = profile === "weights"
  invariant(message || weights || profile === "packing", "profile")
  if (weights) invariant(typeof source === "string" &&
    source.startsWith("hia-asm.v1 hepta.hia.program.v8 runtime_weight_profiles_params\n"), "weights source")
  if (message) invariant(typeof source === "string" &&
    source.startsWith("hia-asm.v1 hepta.hia.program.v8 runtime_sdk_message\n"), "message source")
  const widths = new Map([["u8",8],["u32",32],["u64",64],["usize",64]])
  const numbers = new Set(widths.keys())
  const types = new Set([...numbers, "bool", "readbuf", "mutbuf"])
  const functions = new Map()
  const variable = /^v(?:0|[1-9]\d{0,3})$/
  const fields = s => s === "" ? [] : s.split(",")
  const match = (re, s) => {
    const m = re.exec(s)
    invariant(m !== null)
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
  invariant(typeof source === "string" && source.length > 0 && source.length <= (message ? 450000 : 320000))
  const lines = source.split("\n")
  invariant(/^hia-asm\.v1 hepta\.hia\.program\.v8 [a-z0-9_]+$/.test(lines.shift()) && lines.pop() === "")
  let fn = null, block = null
  for (const line of lines) {
    if (line.startsWith("fn ")) {
      const [name, args, result] = match(/^fn (f\d+)\(([^()]*)\) -> \((u32|u64|bool)\) effects\(read,write,trap\) entry\(b0\)$/, line)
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
        if (code === "const") {
          const [literal] = match(/^\{"value":(true|false|0|[1-9]\d{0,19})\}$/, attr || "")
          op.literal = literal === "true" ? true : literal === "false" ? false : BigInt(literal)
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
    ["int.mul.wrap", (a,b) => a*b], ["bit.and", (a,b) => a&b], ["bit.or", (a,b) => a|b],
    ["bit.xor", (a,b) => a^b]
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
    if (code === "const") return exact() && (typeof op.literal === "boolean" ?
      ty === "bool" : numbers.has(ty) && cast(op.literal,ty) === op.literal)
    if (code === "int.cast") return args.length === 1 && numbers.has(a) && numbers.has(ty)
    if (code === "call") {
      const callee = functions.get(op.callee)
      return callee && ty === callee.result && exact(...callee.params.map(p => p[1]))
    }
    if (code === "buffer.len") return exact(a) && buffer(a) && ty === "usize"
    if (code === "buffer.load") return exact(a,"usize") && buffer(a) && ty === "u8"
    if (code === "buffer.store") return ty === null && exact("mutbuf","usize","u8")
    if (code === "buffer.fill_range") return ty === null && exact("mutbuf","usize","usize","u8")
    if (code === "buffer.move_within") return ty === null && exact("mutbuf","usize","usize","usize")
    if (code === "buffer.copy_range") return ty === null && buffer(args[1]) &&
      exact("mutbuf",args[1],"usize","usize","usize")
    if (code === "select") return exact("bool",ty,ty) && (numbers.has(ty) || ((message || weights) && ty === "bool"))
    if (code === "bool.or" || code === "bool.and") return exact("bool","bool") && ty === "bool"
    if (code === "int.div.checked" || code === "int.rem.checked")
      return message && numbers.has(ty) && exact(ty,ty)
    if (arithmetic.has(code) || code === "int.shl.checked" || code === "int.shr.checked")
      return numbers.has(ty) && exact(ty,ty)
    if ((code === "compare.eq" || code === "compare.ne") && a === "bool")
      return ty === "bool" && exact("bool","bool")
    return compare.has(code) && ty === "bool" && numbers.has(a) && exact(a,a)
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
  // Resolve the validated block-local vN names once. A call owns its slots.
  const slot = name => Number(name.slice(1))
  for (const f of functions.values()) for (const bb of f.blocks.values()) {
    bb.slots = bb.params.map(([v]) => slot(v))
    for (const op of bb.ops) {
      if (op.dst !== null) op.dst = slot(op.dst)
      op.args = op.args.map(slot)
    }
    const t = bb.term
    if (t.result) t.result = slot(t.result)
    if (t.test) t.test = slot(t.test)
    if (t.edges) for (const e of t.edges) e.args = e.args.map(slot)
  }
  const checkRange = (a,start,n) => invariant(start+n <= BigInt(a.byteLength), "range")
  const bytes = a => new Uint8Array(a.buffer,a.byteOffset,a.byteLength)
  return function run(input, output, work, budget) {
    const bounded = (a, limit) => a instanceof Uint8Array && a.length <= limit
    invariant(bounded(input,2097152) && bounded(output,2097152) && bounded(work,weights ? 73728 : message ? 65536 : 4096), "size")
    invariant(Number.isInteger(budget) && budget > 0 && budget <= 40000000, "step limit")
    const out = Uint8Array.from(output), state = Uint8Array.from(work)
    let left = budget, entries = 0
    const spend = () => invariant(--left >= 0, "step limit")
    function call(name, params, depth) {
      invariant(depth < 16, "call depth")
      entries++
      const f = functions.get(name)
      let id = "b0"
      const env = []
      const get = x => env[x]
      for (;;) {
        spend()
        const bb = f.blocks.get(id)
        for (let i=0; i<bb.slots.length; i++) env[bb.slots[i]] = params[i]
        for (const op of bb.ops) {
          spend()
          const {code, ty} = op
          const args = op.args
          const a = env[args[0]], b = env[args[1]], c = env[args[2]]
          let v
          if (arithmetic.has(code)) v = cast(arithmetic.get(code)(a,b),ty)
          else if (compare.has(code)) v = compare.get(code)(a,b)
          else switch (code) {
            case "const": v = op.literal; break
            case "call": v = call(op.callee,args.map(get),depth+1); break
            case "int.cast": v = cast(a,ty); break
            case "select": v = a ? b : c; break
            case "bool.or": v = a || b; break
            case "bool.and": v = a && b; break
            case "int.div.checked":
            case "int.rem.checked":
              invariant(b !== 0n, "zero divisor")
              v = code === "int.div.checked" ? a / b : a % b
              break
            case "int.shl.checked":
            case "int.shr.checked":
              invariant(b < BigInt(widths.get(ty)), "shift")
              v = code === "int.shl.checked" ? cast(a << b,ty) : a >> b
              break
            case "buffer.len": v = BigInt(a.byteLength); break
            case "buffer.load": v = BigInt(a.getUint8(Number(b))); break
            case "buffer.store": a.setUint8(Number(b),Number(c)); break
            case "buffer.fill_range":
              checkRange(a,b,c)
              bytes(a).fill(Number(env[args[3]]),Number(b),Number(b+c))
              break
            case "buffer.copy_range": {
              const start = env[args[3]], n = env[args[4]]
              invariant(a !== b, "alias")
              checkRange(a,c,n)
              checkRange(b,start,n)
              bytes(a).set(bytes(b).subarray(Number(start),Number(start+n)),Number(c))
              break
            }
            case "buffer.move_within": {
              const n = env[args[3]]
              checkRange(a,b,n)
              checkRange(a,c,n)
              bytes(a).copyWithin(Number(b),Number(c),Number(c+n))
              break
            }
            default: throw new TypeError("operation")
          }
          if (op.dst !== null) env[op.dst] = v
        }
        const term = bb.term
        if (term.result !== undefined) return get(term.result)
        const target = term.edges[term.test !== undefined && !get(term.test) ? 1 : 0]
        id = target.id
        params = target.args.map(get)
      }
    }
    const result = Number(call("f0",[new DataView(input.buffer,input.byteOffset,input.length),
                                     new DataView(out.buffer),new DataView(state.buffer)],0))
    return {result, steps: budget-left, entries, output: out, scratch: state}
  }
}
