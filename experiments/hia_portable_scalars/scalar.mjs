// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Only compiled trusted HIA tools enter this adapter. There is no JS code emitter.
const target = "aarch64-linux-android"
const widths = ["u8","u32","u64"]
const CAP = 65536, WORK = 131072, LIMIT = 3000000
const view = v => new DataView(v.buffer,v.byteOffset,v.byteLength)
const word = (bytes,p=0) => Number(view(bytes).getBigUint64(p,true))

function requireAt(ok,stage,code) {
  if (!ok) {
    const err = new Error(stage+" refused"+(code === undefined ? "" : " "+code))
    err.stage = stage
    err.status = code
    throw err
  }
}

function ascii(source) {
  requireAt(typeof source === "string" && !/[^\x00-\x7f]/.test(source),"ascii")
  return Uint8Array.from(source,ch => ch.charCodeAt(0))
}

// HIALOW01 does not transport a public symbol. Bind the name to the actual
// admitted Core and require agreement with an explicit caller selection.
// Preserve the exact input wire. Never round a 64-bit literal through Number.
function nameFromCore(bytes,selected) {
  const check = value => requireAt(value,"profile")
  const id = s => typeof s === "string" && /^[A-Za-z_][A-Za-z_0-9]{0,127}$/.test(s)
  const shape = (value,keys) => check(value && typeof value === "object" &&
    !Array.isArray(value) && Object.keys(value).length === (keys ? keys.split(" ").length : 0) &&
    Object.keys(value).sort().join(" ") === keys)
  const list = (v,max) => { check(Array.isArray(v) && v.length <= max); return v }
  const value = v => {
    shape(v,"name type")
    check(id(v.name) && widths.includes(v.type))
  }
  check(bytes.length <= 16384 && bytes.every(b => b >= 32 && b <= 126 && b !== 92 && b !== 35))
  const source = String.fromCharCode(...bytes)
  const lexical = source.replace(/"value":(0|[1-9]\d{0,19})(?=\})/g,'"value":"#$1"')
  const core = JSON.parse(lexical)
  check(JSON.stringify(core) === lexical)
  const explicit = Object.prototype.hasOwnProperty.call(core,"exports")
  shape(core,explicit ? "exports functions module schema" : "functions module schema")
  check(core.schema === "hepta.hia.program.v8" && id(core.module))
  const [fn] = list(core.functions,1)
  shape(fn,"blocks effects entry name params returns")
  check(id(fn.name) && id(fn.entry) && !fn.name.startsWith("__") &&
    !["main","start","_start","_init","_fini"].includes(fn.name))
  check(!explicit || (list(core.exports,1)[0] === fn.name))
  requireAt(selected === fn.name,"symbol")
  check(!list(fn.effects,0).length && widths.includes(list(fn.returns,1)[0]))
  list(fn.params,6).forEach(value)
  const [block] = list(fn.blocks,1)
  shape(block,"id ops params term")
  check(block.id === fn.entry && JSON.stringify(block.params) === JSON.stringify(fn.params))
  for (const op of list(block.ops,64)) {
    shape(op,"args attrs op out")
    const [v] = list(op.out,1)
    value(v)
    const args = list(op.args,2)
    if (op.op === "const") {
      shape(op.attrs,"value")
      const num = op.attrs.value
      check(args.length === 0 && typeof num === "string" && /^#\d{1,20}$/.test(num) &&
            BigInt(num.slice(1)) < (1n << BigInt(v.type.slice(1))))
    } else {
      shape(op.attrs,"")
      check(["int.add.wrap","int.sub.wrap","int.mul.wrap"].includes(op.op) &&
            args.length === 2 && args.every(id))
    }
  }
  shape(block.term,"op values")
  check(block.term.op === "ret" && id(list(block.term.values,1)[0]))
  return fn.name
}

function request(name,code) {
  const label = ascii(name)
  const bytes = new Uint8Array(64+label.length+code.length)
  bytes.set(ascii("HIAA64O1"))
  for (const [i,n] of [1,label.length,code.length].entries())
    view(bytes).setBigUint64(8+8*i,BigInt(n),true)
  bytes.set(label,64)
  bytes.set(code,64+label.length)
  return bytes
}

function scalarPipeline(tools) {
  const {frontend,packet,lower,write} = tools

  function fromCore(input,selected) {
    requireAt(input instanceof Uint8Array && input.length > 0 && input.length <= 16384,"core-size")
    const core = Uint8Array.from(input)
    const p = packet(core,CAP,LIMIT,WORK,true)
    requireAt(p.n >= 192 && p.n <= 30432 && (p.n-192)%432 === 0,"packet",p.n)
    const plan = p.out.slice(0,p.n)
    const name = nameFromCore(core,selected)
    const l = lower(plan,2480,LIMIT,8,true)
    requireAt(l.n === 0,"lower",l.n)
    const size = word(l.out), frame = word(l.out,8)
    requireAt(size > 0 && size <= 2464 && size%4 === 0 && word(l.work) === size+16 &&
              frame > 0 && frame <= 560 && frame%16 === 0,"code-frame")
    const code = l.out.slice(16,size+16)
    const w = write(request(name,code),4104,LIMIT,8,true)
    requireAt(w.n === 0,"object",w.n)
    const count = word(w.out)
    requireAt(count >= 64 && count <= 4096 && word(w.work) === count+8,"object-frame")
    const wrapped = w.out.slice(0,count+8)
    const steps = {packet:p.steps,lower:l.steps,write:w.steps}
    return {target,name,frame,core,packet:plan,code,wrapped,bytes:wrapped.slice(8),steps}
  }

  function assemble(source,selected) {
    requireAt(typeof source === "string" && source.length > 0 && source.length <= 8192,"source-size")
    const raw = ascii(source)
    const f = frontend(raw,CAP,LIMIT,WORK,true)
    requireAt(f.n > 0 && f.n <= 16384,"frontend",f.n)
    const result = fromCore(f.out.slice(0,f.n),selected)
    result.steps.frontend = f.steps
    return result
  }
  return {assemble,fromCore}
}

export {scalarPipeline,target}
