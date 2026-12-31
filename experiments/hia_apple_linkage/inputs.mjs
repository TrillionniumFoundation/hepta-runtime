// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync} from "node:fs"
import {resolve} from "node:path"
import {createHash} from "node:crypto"
import assert from "node:assert/strict"
import {kit,replay} from "../hia_call_targets/check.mjs"
import {threeBufferProgram} from "../hia_arm64_portable/portable.mjs"
import {build} from "../hia_portable_flow_targets/build.mjs"
import {assemble} from "../hia_portable_flow_targets/assemble.mjs"
import {emit} from "../hia_ios_simulator/emit.mjs"

const [root,...rest]=process.argv.slice(2)
assert.ok(root && !rest.length,"node inputs.mjs HEPTA_ROOT")
const local=s=>readFileSync(new URL("../"+s,import.meta.url),"utf8")
const digest=b=>createHash("sha256").update(b).digest("hex")
function read(inputs,here) {
  const src={}
  for (const [key,[path,id,n,sha]] of Object.entries(inputs)) {
    const bytes=readFileSync(here?new URL("../"+here+"/"+path,import.meta.url):resolve(root,path))
    assert.equal(bytes.length,n)
    assert.equal(createHash("sha1").update("blob "+n+"\0").update(bytes).digest("hex"),id)
    assert.equal(digest(bytes),sha)
    src[key]=bytes.toString("utf8")
  }
  return src
}
const pack=items=>items.map(({name,bytes})=>[name,Buffer.from(bytes).toString("base64"),digest(bytes)])
function calls() {
  const deps=JSON.parse(local("hia_call_targets/dependencies.json"))
  const r=read(deps.runtime,"hia_call_targets")
  const prior=JSON.parse(r["results.json"])
  const parts=JSON.parse(r["plans.json"]).map(p=>({source:r[p.symbol+".hia"],...p}))
  const backend=kit(read(deps.hepta),local("hia_call_targets/x86.hepta.inc"),digest)
  const {report,objects}=replay(backend,parts,prior,digest)
  assert.equal(JSON.stringify(report,null,2)+"\n",local("hia_call_targets/results.json"))
  const mac=objects.filter(x=>x.target==="arm64-apple-macos13")
    .map(x=>({name:x.variant+"_"+x.symbol+".o",bytes:x.bytes}))
  return {label:"call",pack:pack(mac),src:r["probe.cpp"],
    expected:prior.rows.map(t=>t.numeric.checksum+"\n").join(""),
    cases:["agent","shared"].map(k=>[k,"macosx","arm64-apple-macos13",1,3,196608])}
}

function scalar() {
  const support=read(JSON.parse(local("hia_ios_simulator/dependencies.json")),"hia_ios_simulator")
  const src=read(JSON.parse(support["inputs.json"]))
  src.edit=support["z.hia"]
  const rows=JSON.parse(support["results.json"]).rows
  const patches={flow:local("hia_ios_simulator/flow.patch"),driver:local("hia_ios_simulator/driver.patch")}
  const {files,report}=emit(src,patches,rows,digest)
  assert.equal(JSON.stringify(report,null,2)+"\n",local("hia_ios_simulator/objects.json"))
  const items=Object.entries(files).flatMap(([family,v])=>
    v.map(f=>({name:"iphonesimulator_"+family+"_"+f.symbol+".o",bytes:f.bytes})))
  const tools=build(src,digest,threeBufferProgram)
  const targets=[["macos","macosx","arm64-apple-macos13",1],["iphoneos","iphoneos","arm64-apple-ios16.0",2],
    ["iphonesimulator","iphonesimulator","arm64-apple-ios16.0-simulator",7]]
  for (const row of rows) for (const family of ["flow","typed"]) {
    const source=src[row.key]
    for (const [kind,,triple] of targets.slice(0,2)) {
      const obj=assemble(tools,source,family,triple,row.name)
      const known=row.outputs.find(x=>x.target===triple && x.family===family)
      assert.equal(digest(obj.bytes),known.object)
      assert.equal(digest(obj.code),known.text)
      items.push({name:kind+"_"+family+"_"+row.name+".o",bytes:obj.bytes})
    }
  }
  return {label:"scalar",pack:pack(items),src:support["probe.cpp"],
    expected:"cases=65536 calls=327680 checksum=c6a18805\n",
    cases:targets.flatMap(([k,sdk,t,i])=>["flow","typed"].map(p=>[k+"_"+p,sdk,t,i,5,i===1?327680:0]))}
}
const payload=JSON.stringify([calls(),scalar()])+"\n"
assert.equal(digest(payload),"b8abdd26a19d67a249cd73728ad1d04bb1e1773067f2302f503a70c5c726539e")
process.stdout.write(payload)
