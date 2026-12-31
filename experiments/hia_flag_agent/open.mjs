// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync} from "node:fs"
import {resolve} from "node:path"
import {createHash} from "node:crypto"

const digest=x=>createHash("sha256").update(x).digest("hex")
const local=file=>readFileSync(new URL(file,import.meta.url),"utf8")

function read(path,id,n,hash) {
  const bytes=readFileSync(path)
  const git=createHash("sha1").update("blob "+bytes.length+"\0").update(bytes).digest("hex")
  if (bytes.length!==n || git!==id || (hash && hash!==digest(bytes))) throw Error("Hepta dependency")
  return bytes.toString("utf8")
}

async function open(root) {
  const raw=local("inputs.json")
  if (digest(raw)!=="13f24d1092659dd9079c4401e39462ea88c8e1edda861f8783cc3ebd71dfea94") throw Error("manifest")
  const data=new Map()
  for (const [path,id] of Object.entries(JSON.parse(raw))) {
    const value=local(path)
    if (digest(value)!==id) throw Error("Runtime dependency "+path)
    data.set(path,value)
  }
  const file=k=>data.get("../hia_"+k)
  const json=k=>JSON.parse(file(k))
  const collect=inputs=>Object.fromEntries(Object.entries(inputs).map(([key,[path,...pin]])=>
    [key,read(resolve(root,path),...pin)]))
  const scalarInputs=json("portable_multitarget/inputs.json")
  delete scalarInputs.history
  const choice=json("portable_choice/inputs.json")
  for (const k of ["diagnose","trial","shift"]) scalarInputs[k]=choice[k]
  const scalar=collect(scalarInputs)
  const flowInputs=json("portable_flow_targets/inputs.json")
  delete flowInputs.catalog
  delete flowInputs.history
  const files={...collect(flowInputs),edit:file("platform_probe/z.hia")}
  const {make}=await import("./service.mjs")
  return make({file,json,files,scalar,root,read,digest})
}
export {open,digest}
