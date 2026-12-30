// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Rebuild the pinned Hepta scalar.patch and join.awk result without shell commands.
const names=["core_admission","arm64_scalar_packet","arm64_scalar_lowering","arm64_object_container"]

function check(ok,why) {
  if (!ok) throw new Error(why)
}

function apply(original,patch,name) {
  const lines=original.split("\n")
  const rows=patch.split("\n")
  check(rows.shift()==="--- a/"+name+".hepta" && rows.shift()==="+++ b/"+name+".hepta","patch file")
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

function merge(files,sha256) {
  const patches=files.patch.slice(0,-1).split(/\n(?=--- a\/)/)
  const hashes=files.sources.trimEnd().split("\n").map(s=>s.split("  ")[0])
  check(patches.length===4 && hashes.length===5,"recipe")
  let source=files.entry, count=1
  for(const [i,name] of names.entries()) {
    const changed=apply(files[name],patches[i],name)
    check(sha256(changed)===hashes[i],"patched source "+name)
    const lines=changed.split("\n"),offset=count
    check(lines.shift()==="hia-asm.v1 hepta.hia.program.v8 selfhost_exec","declaration")
    source += lines.map(line=>line.replace(/^fn f([0-9]+)\(/,(_,num)=>{
      check(Number(num)+offset===count,"function order")
      return "fn f"+(count++)+"("
    }).replace(/"function":"f([0-9]+)"/,(_,num)=>'"function":"f'+(Number(num)+offset)+'"')).join("\n")
  }
  check(count===144 && sha256(source)===hashes[4],"merged source")
  return source
}

export {merge}
