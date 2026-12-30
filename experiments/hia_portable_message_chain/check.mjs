// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync} from "node:fs"
import {createHash} from "node:crypto"
import {chain} from "./chain.mjs"
import {meter,compareNative} from "./meter.mjs"
import {need} from "../hia_arm64_portable_inputs/fixtures.mjs"
import {checks} from "../hia_arm64_portable_inputs/checks.mjs"

const args = process.argv.slice(2)
if (args.length && (args.length !== 2 || args[0] !== "--native-receipts"))
  throw new Error("Usage: node check.mjs [--native-receipts events.jsonl]")
const local = path => readFileSync(new URL(path,import.meta.url),"utf8")
const read = path => local("../../"+path)
const sha = value => createHash("sha256").update(value).digest("hex")
const save = data => JSON.stringify(data,null,2)+"\n"
const controls = checks(sha)
const result = chain(read,sha)
need(save(result) === local("./chain.json"), "chain receipts")
const rows = meter(read,sha)
need(save(rows) === local("./ticks.json"), "packing receipts")
if (args.length) compareNative(readFileSync(args[1],"utf8"),rows,sha)
console.log(JSON.stringify({
  controls, records:result.calls.length, links:result.links.length, prior:rows.length,
  nativeReceiptsCompared:!!args.length,
  portableSteps:rows.reduce((n,r) => n+r.steps,0),
  callEntries:rows.reduce((n,r) => n+r.entries,0),
  projectedVMTicks:rows.reduce((n,r) => n+r.vm,0)
},null,2))
