// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync} from "node:fs"
import {fileURLToPath} from "node:url"
import {resolve} from "node:path"
import {createHash} from "node:crypto"

export function inputs(root) {
  const here = fileURLToPath(new URL("../../",import.meta.url))
  const base = {runtime:here,hepta:resolve(root)}
  const manifest = JSON.parse(readFileSync(new URL("./inputs.json",import.meta.url),"utf8"))
  const result = {}
  for (const [k,[project,path,blob,size]] of Object.entries(manifest)) {
    const bytes = readFileSync(resolve(base[project],path))
    const stamp = createHash("sha1").update("blob "+bytes.length+"\0").update(bytes).digest("hex")
    if (stamp !== blob || bytes.length !== size) throw new Error("wrong input "+path)
    const text = bytes.toString("utf8")
    result[k] = path.endsWith(".jsonl") ? text.trimEnd().split("\n").map(JSON.parse) :
        path.endsWith(".json") ? JSON.parse(text) : text
  }
  result.pairs = result.primary.concat(result.fresh)
  delete result.primary
  delete result.fresh
  return result
}
