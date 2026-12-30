// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync} from "node:fs"
import {createHash} from "node:crypto"
import {resolve} from "node:path"
import {threeBufferProgram} from "../hia_arm64_portable/portable.mjs"
import {build} from "./pipeline.mjs"

const args = process.argv.slice(2)
const [hepta,mode,label,target] = args
if (!hepta || ({test:2,image:3,object:4})[mode]!==args.length)
  throw Error("node run.mjs HEPTA_ROOT test | image cli|cold | object frontend|cli|cold TARGET")
const pins = JSON.parse(readFileSync(new URL("inputs.json",import.meta.url),"utf8"))
const digest = data => createHash("sha256").update(data).digest("hex")
const data = {}
for (const [key,[path,blob,n,sha]] of Object.entries(pins.inputs)) {
  const raw = readFileSync(resolve(hepta,path))
  const git = createHash("sha1").update("blob "+raw.length+"\0").update(raw).digest("hex")
  if (raw.length!==n || digest(raw)!==sha || git!==blob) throw Error("untrusted "+key)
  data[key] = raw.toString("utf8")
}
const value = build(data,pins,threeBufferProgram,digest,mode,label,target)
process.stdout.write(mode==="test" ? JSON.stringify(value,null,2)+"\n" : value)
