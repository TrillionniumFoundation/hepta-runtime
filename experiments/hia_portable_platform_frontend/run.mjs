// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync} from "node:fs"
import {resolve} from "node:path"
import {createHash} from "node:crypto"
import {threeBufferProgram} from "../hia_arm64_portable/portable.mjs"
import {context} from "../hia_portable_platform/build.mjs"
import {need} from "../hia_portable_platform/elf.mjs"
import {prepare,compile,selected,targets} from "./pipeline.mjs"
import {identity,controls,lowerBudget} from "./audit.mjs"
import {verifySources,report} from "./summary.mjs"

const [root,mode,id,target,...extra] = process.argv.slice(2)
const single = mode==="object"
need(root && !extra.length && (single
  ? selected.includes(+id) && String(+id)===id && targets.includes(target)
  : (mode==="test" || mode==="controls" || mode==="limit") && id===undefined),
  "node run.mjs HEPTA_ROOT test|controls|limit|object ID TARGET")
const digest = bytes=>createHash("sha256").update(bytes).digest("hex")
const own = file=>readFileSync(new URL(file,import.meta.url),"utf8")
const load = path=>readFileSync(resolve(root,path))
const pinned = own("../hia_portable_platform/inputs.json")
need(digest(pinned)==="3a57143cb47b50442187a972d8fab3cb80c72059702c46c49dcc73b0e5e40ea2","pins")
const data = {}
for (const [key,[path,,size,sha]] of Object.entries(JSON.parse(pinned).inputs)) {
  const b = load(path)
  need(b.length===size && digest(b)===sha,"source "+key)
  data[key] = b.toString("utf8")
}
const matrix = load("experiments/hia_arm64_deferred/matrix.jsonl").toString("utf8")
const proof = load("experiments/hia_composite_five/report.json").toString("utf8")
verifySources(own("../hia_arm64_portable/portable.mjs"),own("wide.mjs"),matrix,
              data.ledger.trimEnd().split("\n").map(JSON.parse),digest)
const ctx = context(data,threeBufferProgram,digest)
const set = prepare(ctx,data,proof,threeBufferProgram)
const emit = i=>compile(set,i,load(set.rows[i].path))
const version = identity(ctx)
if (mode==="limit") {
  process.stdout.write(JSON.stringify(lowerBudget(set,load))+"\n")
} else if (single) {
  process.stdout.write(emit(+id).outputs[targets.indexOf(target)])
} else {
  const tests = {version,...controls(set,load)}
  const result = mode==="test" ? report(set,selected.map(i=>emit(i).record),tests) : tests
  process.stdout.write(JSON.stringify(result,null,2)+"\n")
}
