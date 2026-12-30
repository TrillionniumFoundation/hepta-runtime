// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync} from "node:fs"
import {portableTools} from "./portable.mjs"
import {pairedWire} from "./timings.mjs"
import {inputs} from "./files.mjs"
import {replay} from "./replay.mjs"

const [, ,root,action = "test"] = process.argv
if (!root || !["test","explain","count"].includes(action))
  throw new Error("usage: node run.mjs HEPTA [test|explain|count]")
const data = inputs(root)
const tools = portableTools(data.diagnose,data.trial)
let result
if (action === "test") {
  result = replay(data,portableTools,pairedWire)
  const expected = JSON.parse(readFileSync(new URL("./results.json",import.meta.url),"utf8"))
  if (JSON.stringify(expected) !== JSON.stringify(result)) throw new Error("different replay")
} else if (action === "explain") {
  result = tools.diagnose(readFileSync(0,"utf8"))
} else {
  const {name,margin} = JSON.parse(readFileSync(0,"utf8"))
  const i = data.quad.names.indexOf(name)
  if (!Object.hasOwn(data.decisions.receipts,name)) throw new Error("unknown or identical pair")
  const counts = tools.count(pairedWire(data.pairs,i,margin))
  result = {name,context:"Recorded Apple M5 macOS 26.6.2 measurements",...counts,
            timingCriterion:counts.accepted && counts.groupMask === 15,
            proposalSelected:false,artifactExecution:false}
}
console.log(JSON.stringify(result,null,2))
