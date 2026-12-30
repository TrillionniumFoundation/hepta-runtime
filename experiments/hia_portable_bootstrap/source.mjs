// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Replay only exact-position diff hunks. Names from headers are never paths.
function apply(source,diff) {
  const need = ok => { if (!ok) throw Error("invalid patch") }
  const lines = s => {
    need(s.endsWith("\n") && !s.includes("\r"))
    return s.slice(0,-1).split("\n")
  }
  const old = lines(source), [a,b,...rows] = lines(diff)
  need(a.startsWith("--- ") && b.startsWith("+++ "))
  const out = []
  let i = 0, j = 0
  while (i<rows.length) {
    const match = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@$/.exec(rows[i++])
    need(match)
    const [,x,n=1,y,m=1] = match
    const start = +x-Number(+n!==0)
    need(start>=j && start<=old.length)
    while (j<start) out.push(old[j++])
    const dest = out.length
    need(+y===dest+Number(+m!==0))
    while (i<rows.length && !rows[i].startsWith("@@ ")) {
      const row = rows[i++], mark = row[0], item = row.slice(1)
      need(" +-".includes(mark))
      if (mark!=="+") need(old[j++]===item)
      if (mark!=="-") out.push(item)
    }
    need(j===start+(+n) && out.length===dest+(+m))
  }
  return out.concat(old.slice(j)).join("\n")+"\n"
}

function restore(inputs) {
  const chain = keys => keys.split(" ").map(key=>inputs[key]).reduce(apply)
  return {assembler:chain("cli p0 p1 p2 p3"),writer:chain("writer w0 w1")}
}

export {restore}
