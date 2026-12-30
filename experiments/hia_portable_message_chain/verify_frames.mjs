// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync} from "node:fs"
import {createHash} from "node:crypto"
import {frame,wire} from "./wire.mjs"
import {bytes,need} from "../hia_arm64_portable_inputs/fixtures.mjs"

if (process.argv.length !== 3) throw new Error("Usage: node verify_frames.mjs EVENTS.jsonl")
const raw = readFileSync(process.argv[2],"utf8")
const read = path => readFileSync(new URL("../../"+path,import.meta.url),"utf8")
const sha = value => createHash("sha256").update(value).digest("hex")

const bad = [
  () => frame(bytes(0),bytes(1),bytes(1)),
  () => frame(bytes(1),bytes(2**21+1),bytes(1)),
  () => frame(bytes(1),bytes(1),bytes(4097)),
  () => frame(bytes(1),bytes(1),bytes(1),2**32),
  () => wire(read,sha,raw+" ")
]
for (const run of bad) {
  let rejected = false
  try { run() } catch (e) { rejected = e instanceof Error }
  need(rejected,"control not rejected")
}
console.log(JSON.stringify({controls:bad.length,...wire(read,sha,raw)},null,2))
