// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync,writeFileSync} from "node:fs"
import {resolve} from "node:path"
import {execFileSync} from "node:child_process"
import {createHash} from "node:crypto"
import assert from "node:assert/strict"
import {check} from "./check.mjs"

const [out,...more]=process.argv.slice(2)
assert.equal(more.length,0)
const local=p=>readFileSync(new URL(p,import.meta.url),"utf8")
const sha=bytes=>createHash("sha256").update(bytes).digest("hex")
const tool=local("vector.hepta.inc"), bindings=local("bindings.json")
assert.equal(sha(tool),"34a9b711cd9ec175216fb354a3f48a11643878d2ecac39c4d3536d9f19d25f2a")
assert.equal(sha(bindings),"694f781c5795da683f7715aa6395e0be438ec54181deb289a9fad43a9f8d8f30")
const {fixtures,accepted,refused}=check(tool,JSON.parse(local("plans.json")),JSON.parse(bindings),sha)
assert.equal(accepted,57)
assert.equal(refused,81)
if (out) {
  assert.equal(process.arch,"arm64")
  assert.equal(process.platform,"linux")
  for (const item of fixtures) {
    const root=resolve(out,item.name)
    writeFileSync(root+".s",item.assembly,{flag:"wx"})
    execFileSync("as",["-o",root+".gnu.o",root+".s"])
    execFileSync("objcopy",["--only-section=.text","-O","binary",root+".gnu.o",root+".text"])
    assert.deepEqual(readFileSync(root+".text"),Buffer.from(item.text))
    writeFileSync(root+".o",item.bytes,{flag:"wx"})
  }
}
console.log(JSON.stringify({accepted,refused,gnu:out?fixtures.length:0,bindings:sha(bindings)}))
