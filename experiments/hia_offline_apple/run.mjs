// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {resolve} from "node:path"
import assert from "node:assert/strict"
import {emit,digest,local} from "./emit.mjs"

const [dir,mode,...rest]=process.argv.slice(2)
if (!dir || !["objects","link","host"].includes(mode) || rest.length)
  throw Error("usage: node run.mjs PACKAGE objects|link|host")
const {groups,report}=await emit(resolve(dir))
const payload=JSON.stringify(report,null,2)+"\n"
assert.equal(payload,local("objects.json"))
if (mode==="objects") process.stdout.write(payload)
else {
  const {exercise}=await import("./link.mjs")
  const result=exercise(groups,mode)
  process.stdout.write(JSON.stringify({...result,objectsSHA256:digest(payload)},null,2)+"\n")
}
