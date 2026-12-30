// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {createHash} from "node:crypto"
import {resolve} from "node:path"
import {readFileSync} from "node:fs"

const digest=bytes=>createHash("sha256").update(bytes).digest("hex")
const local=name=>readFileSync(new URL(name,import.meta.url),"utf8")
function pinned(manifest,root) {
  const files={}
  for (const [key,[path,id,size,sha]] of Object.entries(manifest)) {
    const bytes=readFileSync(root?resolve(root,path):new URL(path,import.meta.url))
    const blob=createHash("sha1").update("blob "+bytes.length+"\0").update(bytes).digest("hex")
    if (bytes.length!==size || blob!==id || digest(bytes)!==sha)
      throw new Error("dependency mismatch "+key)
    files[key]=bytes.toString("utf8")
  }
  return files
}
function previous() {
  const files=pinned(JSON.parse(local("dependencies.json")))
  return {info:JSON.parse(files["results.json"]).package,
    pins:JSON.parse(files["dependencies.json"])}
}

export {digest,local,pinned,previous}
