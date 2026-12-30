// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Rebuild the short-name revision used in the native six-target differential.


function check(ok,why) {
  if (!ok) throw new Error(why)
}

function apply(original,patch,name) {
  const lines=original.split("\n")
  const rows=patch.split("\n")
  check(rows.shift()==="--- a/"+name && rows.shift()==="+++ b/"+name,"patch file")
  const result=[]
  let at=0
  for (let i=0;i<rows.length;) {
    const header=/^@@ -(\d+),(\d+) \+(\d+),(\d+) @@$/.exec(rows[i++])
    check(header,"patch range")
    const [start,removed,target,added]=header.slice(1).map(Number)
    check(start>at && start<=lines.length,"patch position")
    result.push(...lines.slice(at,start-1))
    at=start-1
    check(result.length===target-1,"target")
    while (i<rows.length && !rows[i].startsWith("@@ ")) {
      const op=rows[i][0],body=rows[i++].slice(1)
      check(op===" " || op==="-" || op==="+","edit")
      if(op!=="+") check(lines[at++]===body,"patch context")
      if(op!=="-") result.push(body)
    }
    check(at===start-1+removed && result.length===target-1+added,"length")
  }
  return result.concat(lines.slice(at)).join("\n")
}

function flowSource(files,digest) {
  const name="experiments/hia_portable_flow/flow.hepta.inc"
  const patch=files.short.trimEnd().split(/\n(?=--- a\/)/).find(s=>s.startsWith("--- a/"+name+"\n"))
  const front=apply(files.flow,patch,name)
  check(digest(front)==="12b6b2b76cfb2cb5cdc3b61297dbb19816a04fd0f75e1f7bc023da9934fe408b","flow input")
  const core=apply(files.admit,files.offset.trimEnd(),"core_admission.hepta")
  const joined=front+core.slice(core.indexOf("\n")+1).replace(/^fn f0\(/,"fn f76(")
  check(digest(joined)==="867d778742a7520bd953ad5bcb62009aee3d7ede31e1595dee223aba777d1e90","flow output")
  return joined
}

function build(files,digest,threeBufferProgram) {
  return {
    front:threeBufferProgram(files.front),
    flow:threeBufferProgram(flowSource(files,digest)),
    x64:threeBufferProgram(files.x64),
    admit:threeBufferProgram(files.admit),
    typed:threeBufferProgram(files.typed),
    windows:threeBufferProgram(files.windows),
    driver:threeBufferProgram(files.driver)
  }
}

export {build}
