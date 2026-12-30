// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync} from "node:fs"
import {createHash} from "node:crypto"
import {exercise} from "./cases.mjs"
import {controls} from "./checks.mjs"
import {verifyPrefixes} from "./prefixes.mjs"

const local = path => readFileSync(new URL(path,import.meta.url),"utf8")
const read = path => local("../../"+path)
const sha = value => createHash("sha256").update(value).digest("hex")
const result = exercise(read,sha)
if (JSON.stringify(result,null,2)+"\n" !== local("./result.json"))
  throw new Error("unexpected projection receipts")
const tests = controls(read,sha)
const prefixes = verifyPrefixes(read,sha)
if (JSON.stringify(prefixes,null,2)+"\n" !== local("./prefixes.json"))
  throw new Error("unexpected empty-input receipts")
const {programs,agreements,calls} = result
console.log(JSON.stringify({programs,cases:agreements.length,calls:calls.length,controls:tests,
  emptyInputCalls:prefixes.reduce((n,p)=>n+p.cases.length,0),
  steps:calls.reduce((n,r)=>n+r.steps,0),entries:calls.reduce((n,r)=>n+r.entries,0)},null,2))
