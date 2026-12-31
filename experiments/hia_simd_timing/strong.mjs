// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Normalize only the two-way exchange. All arithmetic is modulo 2^32.
// The selector is zero or one, so a + (b - a) * selector is exactly a or b.
import {readFileSync,writeFileSync,renameSync} from "node:fs"
import {execFileSync} from "node:child_process"
import {fileURLToPath} from "node:url"
import {resolve} from "node:path"
import {createHash} from "node:crypto"
import assert from "node:assert/strict"
const sha=s=>createHash("sha256").update(s).digest("hex")
const args=process.argv.slice(2)
assert.ok(args.length===0 || args.length===2)
const dir=fileURLToPath(new URL(".",import.meta.url))
if (args.length===2) {
  assert.equal(process.platform,"linux")
  assert.equal(process.arch,"arm64")
  const src=readFileSync(resolve(dir,"bench.sh"),"utf8")
  assert.equal(sha(src),"7bb4837b4010620a27f8e5e2aa87afb94cdcdaaf3be2763be5c2ec1ead0efea0")
  execFileSync(process.execPath,[resolve(dir,"prepare.mjs"),...args,process.cwd()],{stdio:"inherit"})
  const driver=src.slice(src.indexOf('cp "$D/bench.cpp"'))
  writeFileSync("driver.sh",'set -euo pipefail\nD=$1\n'+driver,{flag:"wx"})
}
const original=readFileSync("loops.rs","utf8")
assert.equal(sha(original),"11439a9d64ab8b70db89b99efc84aff2a9b94c41016b9bc63cca5de04867970c")
const branch="if n & 1 != 0 { b } else { a }"
assert.equal(original.split(branch).length,2)
const strong=original.replace(branch,"a.wrapping_add(b.wrapping_sub(a).wrapping_mul(n & 1))")
assert.equal(sha(strong),"9759b20016643b800c4ef71f0a6c476a5e8d9705d3ebebce6ccfe6230472da9d")
writeFileSync("loops.vector.rs",strong,{flag:"wx"})
renameSync("loops.vector.rs","loops.rs")
assert.equal(readFileSync("loops.rs","utf8"),strong)
console.log("Rust exchange",sha(original),sha(strong))
if (args.length===2)
  execFileSync("bash",["driver.sh",dir],{stdio:"inherit",env:{...process.env,LC_ALL:"C"}})
