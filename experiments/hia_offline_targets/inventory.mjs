// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {need} from "./policy.mjs"

// The distribution experiment knows exactly one previously built package.
// No trusted code is loaded from its directory before these checks.
const packageID="ed2770cc54ce101ea6e3e7187b630a5f17c1fb6ba3aa6610a045ac80619bf5bb"
const base="runtime/experiments/hia_"
function inventory(read,digest,decode) {
  const index=read("index.json"),launcher=read("agent.mjs")
  need(digest(digest(index)+"\n"+digest(launcher)+"\n")===packageID,"wrong_package")
  const meta=JSON.parse(decode(index))
  const tables=new Map()
  const keep=["arm64_flags/bindings.json","x64_flags/results.json","portable_flow_targets/results.json"]
  for (const [path,[length,pin]] of Object.entries(meta.files)) {
    const raw=read(path)
    need(raw.length===length && digest(raw)===pin,"package_input")
    if (keep.some(k=>path===base+k)) tables.set(path,JSON.parse(decode(raw)))
  }
  const [arms,x64,prior]=keep.map(k=>tables.get(base+k))
  need(arms.cases.length===5 && x64.records.length===10 && prior.rows.length===5,"case_set")
  return {digest,packageID,arms,x64,prior}
}
export {inventory}
