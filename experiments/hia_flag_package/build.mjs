// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// The bound index is the complete copy list. No scans, Git metadata or network.
import {readFileSync,lstatSync,mkdirSync,writeFileSync} from "node:fs"
import {resolve,dirname} from "node:path"
import {createHash} from "node:crypto"
import {fileURLToPath} from "node:url"

const [hepta,destination,...extra]=process.argv.slice(2)
if (!hepta || !destination || extra.length)
  throw Error("node build.mjs HEPTA_ROOT NEW_DIRECTORY")
if (Number(process.versions.node.split(".")[0])<22) throw Error("Node 22 or later required")
const recipe=fileURLToPath(new URL(".",import.meta.url))
const runtime=resolve(recipe,"../..")
const output=resolve(destination)
const sha=data=>createHash("sha256").update(data).digest("hex")
const index=readFileSync(resolve(recipe,"index.json"))
const launcher=readFileSync(resolve(recipe,"agent.mjs"))
const sha256=sha(sha(index)+"\n"+sha(launcher)+"\n")
if (sha256!=="ed2770cc54ce101ea6e3e7187b630a5f17c1fb6ba3aa6610a045ac80619bf5bb")
  throw Error("unexpected recipe or launcher")
const {schema,files}=JSON.parse(index)
function origin(path) {
  if (path==="README.md") return resolve(recipe,"USAGE.md")
  if (path==="NOTICE.md") return resolve(recipe,path)
  if (path==="LICENSE") return resolve(runtime,path)
  if (path.startsWith("hepta/")) return resolve(hepta,path.slice(6))
  if (path.startsWith("runtime/")) return resolve(runtime,path.slice(8))
  throw Error("unmapped "+path)
}

// Check every input before creating the destination. No partial launcher is
// made visible until the whole payload and the index have been read back.
const contents=new Map()
for (const [name,[size,digest]] of Object.entries(files)) {
  const path=origin(name)
  const stat=lstatSync(path)
  if (!stat.isFile() || stat.size!==size) throw Error("input size or type "+name)
  const data=readFileSync(path)
  if (sha(data)!==digest || data.includes(0)) throw Error("input identity "+name)
  contents.set(name,data)
}
contents.set("index.json",index)
contents.set("agent.mjs",launcher)
mkdirSync(output,{mode:0o700})
let bytes=0
for (const [name,data] of contents) {
  const path=resolve(output,name)
  mkdirSync(dirname(path),{recursive:true,mode:0o700})
  writeFileSync(path,data,{flag:"wx",mode:0o600})
  if (!readFileSync(path).equals(data)) throw Error("readback "+name)
  bytes+=data.length
}
console.log(JSON.stringify({schema,files:contents.size,bytes,sha256}))
