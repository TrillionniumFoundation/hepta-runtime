// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync} from "node:fs"
import {createHash} from "node:crypto"
import {resolve} from "node:path"
import {threeBufferProgram} from "../hia_arm64_portable/portable.mjs"
import {test} from "./verify.mjs"

const [hepta,...rest] = process.argv.slice(2)
if (!hepta || rest.length) throw Error("node run.mjs HEPTA_ROOT")
const pins = JSON.parse(readFileSync(new URL("../hia_portable_bootstrap/inputs.json",import.meta.url),"utf8"))
const digest = data => createHash("sha256").update(data).digest("hex")
const data = {}
for (const [key,[path,blob,n,sha]] of Object.entries(pins.inputs)) {
  const raw = readFileSync(resolve(hepta,path))
  const git = createHash("sha1").update("blob "+raw.length+"\0").update(raw).digest("hex")
  if (raw.length!==n || digest(raw)!==sha || git!==blob) throw Error("untrusted "+key)
  data[key] = raw.toString("utf8")
}
const value = test(data,pins,threeBufferProgram,digest)
process.stdout.write(JSON.stringify(value,null,2)+"\n")
