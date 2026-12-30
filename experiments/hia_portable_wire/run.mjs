// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync} from "node:fs"
import {createHash} from "node:crypto"
import {resolve} from "node:path"
import {threeBufferProgram} from "../hia_arm64_portable/portable.mjs"
import {scalarPipeline} from "../hia_portable_scalars/scalar.mjs"
import {reference} from "../hia_portable_scalars/model.mjs"
import {encodeHiaJson} from "./wire.mjs"
import * as layout from "./layout.mjs"
import {replay} from "./replay.mjs"

const [hepta,...extra] = process.argv.slice(2)
if (!hepta || extra.length) throw Error("usage: node run.mjs HEPTA_ROOT")
const read = name => JSON.parse(readFileSync(new URL(name,import.meta.url),"utf8"))
const inputs = {...read("../hia_portable_scalars/inputs.json"),...read("inputs.json")}
const digest = bytes => createHash("sha256").update(bytes).digest("hex")

function load(key) {
  const [path,id,n,sha] = inputs[key]
  const bytes = readFileSync(resolve(hepta,path))
  const git = createHash("sha1").update("blob "+bytes.length+"\0").update(bytes).digest("hex")
  if (bytes.length !== n || git !== id || digest(bytes) !== sha) throw new Error("tool mismatch "+key)
  return bytes.toString("utf8")
}

const names = ["frontend","packet","lower","write","wire","frame","pack"]
const tools = Object.fromEntries(names.map(key=>[key,threeBufferProgram(load(key))]))
// Four successful HIAWIR02 outputs from Hepta hia_arm64_wire_calls,
// receipt SHA-256 7df00e3f38379cdfdf84f641cd489507f87407526ee132c2ff64f4667c3075dc.
const history = {
  "utf8": "8af3ea43f5c4d40f154fe5c30c1a5c59d7a4e5da4c34e19d6ccc7c4475219f24",
  "ascii-sort": "0777643c134ddc1426a7354e48bdbbefeec98ed3e973c1298685a7575cbd6e6c",
  "Core-37": "825f6c2d945aad48dab664a138c0942c4c0403122db041cfd7f19d6b6b3b506c",
  "Core-73": "cff96a92c6b07407a327b9aecdb87262bcf3cbb82db0ba8728f9e8d7e1e0629e"
}
function checkNative(name,bytes) {
  if (digest(bytes)!==history[name]) throw Error("native JSON mismatch "+name)
}
const report = replay(tools,encodeHiaJson,layout,read("templates.json"),scalarPipeline,reference,checkNative)
process.stdout.write(JSON.stringify(report,null,2)+"\n")
