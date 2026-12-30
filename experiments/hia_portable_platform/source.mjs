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

const names = ["route","nominal","task","admission","version","emit",
               "frontend","assembler","writer","driver","windows"]
function source(data) {
  const chain = keys => keys.split(" ").map(key=>data[key]).reduce(apply)
  const flat = text=>text.replace(/^([^\n]+) [^ \n]+\n/,"$1 pipeline_native\n")
  return [
    chain("route r0 r1 r2"),data.nominal,data.task,flat(data.admission),
    flat(data.version),chain("emit e0 e1"),flat(data.frontend),
    chain("cli p0 p1 p2 p3"),chain("writer w0 w1 w2"),data.driver,data.windows
  ]
}

export {source,names}
