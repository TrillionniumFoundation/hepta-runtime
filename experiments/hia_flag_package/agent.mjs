// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync,lstatSync} from "node:fs"
import {fileURLToPath} from "node:url"
import {createHash} from "node:crypto"

const [mode,...extra]=process.argv.slice(2)
if (extra.length || !["verify","test","replay","stdio"].includes(mode))
  throw Error("node agent.mjs verify|test|replay|stdio")
if (Number(process.versions.node.split(".")[0])<22) throw Error("Node 22 or later required")
const sha=data=>createHash("sha256").update(data).digest("hex")
const here=name=>new URL(name,import.meta.url)
const read=name=>readFileSync(here(name))
const index=read("index.json")
const id=sha(index)
if (id!=="bdb6e0ea9b118da3c67c16db7ba46344192d4d1f262696aaf449797a5a405f78") throw Error("index identity")
const {schema,files}=JSON.parse(index)
const launcher=read("agent.mjs")
let bytes=index.length+launcher.length
const checked=new Set()
for (const [path,[size,hash]] of Object.entries(files)) {
  const parts=path.split("/")
  for (let n=1;n<parts.length;n++) {
    const parent=parts.slice(0,n).join("/")
    if (!checked.has(parent)) {
      if (!lstatSync(here(parent)).isDirectory()) throw Error("directory "+parent)
      checked.add(parent)
    }
  }
  const stat=lstatSync(here(path))
  if (!stat.isFile() || stat.size!==size || sha(read(path))!==hash) throw Error("package input "+path)
  bytes+=size
}

const root=fileURLToPath(here("hepta/"))
const start="./runtime/experiments/hia_flag_agent/"
if (mode==="verify") {
  const sha256=sha(id+"\n"+sha(launcher)+"\n")
  console.log(JSON.stringify({schema,files:Object.keys(files).length+2,bytes,sha256}))
} else if (mode==="test") {
  const {open}=await import(start+"open.mjs")
  const {exercise}=await import(start+"session.mjs")
  const {create}=await open(root)
  const reply=create()
  const result=await exercise(async raw=>reply(raw))
  const text=JSON.stringify(result,null,2)+"\n"
  if (text!==read(start+"results.json").toString("utf8")) throw Error("session mismatch")
  process.stdout.write(text)
} else {
  // Keep the stdio service in this process. The original replay intentionally
  // starts one child server and never starts a candidate.
  const target=start+(mode==="stdio"?"server.mjs":"replay.mjs")
  process.argv=[process.execPath,fileURLToPath(here(target)),root]
  if (mode==="stdio") process.argv.push("stdio")
  await import(target)
}
