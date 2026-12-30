// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// The original HIA frontend emits Core JSON. Re-render the exact accepted source,
// preserving all decimal strings for 64-bit literals beyond Number.MAX_SAFE_INTEGER.
function checkFrontend(threeBufferProgram,frontend,source) {
  function check(ok) {
    if (!ok) throw new Error("HIA frontend replay")
  }
  const run = threeBufferProgram(frontend)
  const bytes = Uint8Array.from(source,c => c.charCodeAt(0))
  check(bytes.length === source.length && !/[^\x00-\x7f]/.test(source))
  const {n,out,steps} = run(bytes,65536,3000000,131072,true)
  check(n > 0 && n <= out.length)
  check(run(bytes,65536,3000000,65535,true).n === 0xfffffffd)
  const core = Array.from(out.subarray(0,n),x => String.fromCharCode(x)).join("")
  const obj = JSON.parse(core.replace(/"value":([0-9]+)(?=\})/g,'"value":"$1"'))
  check(obj.schema === "hepta.hia.program.v9" && obj.module === "selfhost_exec")
  const join = args => "("+args.join(",")+")"
  const decl = p => p.name+":"+p.type
  const params = ps => join(ps.map(decl))
  const dest = e => e.target+join(e.args)
  const lines = ["hia-asm.v1 "+obj.schema+" "+obj.module]
  let blocks = 0, operations = 0
  for (const f of obj.functions) {
    lines.push("fn "+f.name+params(f.params)+" -> "+join(f.returns)+" effects"+join(f.effects)+" entry("+f.entry+")")
    for (const b of f.blocks) {
      blocks++
      lines.push("block "+b.id+params(b.params))
      for (const op of b.ops) {
        operations++
        const attrs = op.op === "const" ? '{"value":'+op.attrs.value+'}' :
          (Object.keys(op.attrs).length ? JSON.stringify(op.attrs) : "")
        check(op.out.length < 2)
        lines.push("  "+(op.out.length ? decl(op.out[0]) : "_")+" = "+op.op+join(op.args)+(attrs?" "+attrs:""))
      }
      const t = b.term
      if (t.op === "ret") lines.push("  ret"+join(t.values))
      else if (t.op === "jump") lines.push("  jump "+dest(t))
      else {
        check(t.op === "branch")
        lines.push("  branch "+t.cond+" "+dest(t.then)+" "+dest(t.else))
      }
    }
    lines.push("end")
  }
  check(lines.join("\n")+"\n" === source)
  return {sourceBytes:bytes.length,coreBytes:n,steps,functions:obj.functions.length,blocks,operations,
          exactSource:true,shortWorkspaceRefused:true}
}

export {checkFrontend}
