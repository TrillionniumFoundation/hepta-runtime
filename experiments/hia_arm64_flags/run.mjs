// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict"
import {createHash} from "node:crypto"
import {readFileSync,writeFileSync} from "node:fs"
import {resolve,join} from "node:path"
import {tools,checkPlans,tests} from "./flags.mjs"

const [root,dir,...extra]=process.argv.slice(2)
if (!root || extra.length) throw Error("node run.mjs HEPTA_ROOT [EMPTY_OBJECT_DIR]")
const local=k=>readFileSync(new URL(k,import.meta.url),"utf8")
const sha=data=>createHash("sha256").update(data).digest("hex")
const prior=local("../hia_flow_plans/bindings.json")
assert.equal(sha(prior),"5784d282b7b91eb47bfa97a5d06a5a2d301f231bb3fd2e633c5710ef7dc22b76")
const known=local("bindings.json")
assert.equal(sha(known),"3720648274fd8e121a46165c3dd6ba520fb97b08c1847b1570e37e3abdecbaf2")
const paths=JSON.parse(local("../hia_portable_choice/inputs.json"))
const sources={}
for (const key of ["frontend","diagnose","trial","shift"]) {
  const [path,blob,size]=paths[key],raw=readFileSync(resolve(root,path))
  assert.equal(raw.length,size)
  assert.equal(createHash("sha1").update("blob "+size+"\0").update(raw).digest("hex"),blob)
  sources[key]=raw.toString("utf8")
}
const backend=tools(sources,{diagnose:local("diagnose.patch"),shift:local("shift.patch")},paths,sha)
const {cases,elf}=checkPlans(backend,JSON.parse(prior),JSON.parse(local("plans.json")),sha)
assert.equal(JSON.stringify({cases},null,2)+"\n",known)
const controls=tests(backend)
assert.deepEqual(controls,{positive:116,negative:44})
assert.equal(elf.length,5)
const lengths=cases.map(c=>c.words.length)
assert.deepEqual(lengths,[5,3,15,3,3])
console.log("HIA-FLAGS",lengths,controls,sha(known))
if (dir) {
  for (const {name,bytes} of elf) writeFileSync(join(dir,name+".o"),bytes,{flag:"wx"})
}
