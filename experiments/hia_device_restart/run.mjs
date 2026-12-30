// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {digest,local,pinned,previous} from "./pins.mjs"

const [mode,root,...extra]=process.argv.slice(2)
if (!root || extra.length || !["model","test"].includes(mode))
  throw new Error("usage: node run.mjs model|test TRUSTED_HEPTA_ROOT")
const {info,pins}=previous()
pinned(pins.runtime)
const files=pinned(pins.hepta,root)
const {threeBufferProgram}=await import("../hia_arm64_portable/portable.mjs")
const {inspect}=await import("../hia_portable_flow_targets/readback.mjs")
const {rebuild}=await import("../hia_device_recovery/package.mjs")
const {baseline}=await import("./scenarios.mjs")
const data=rebuild(files,digest,threeBufferProgram,inspect)
if (JSON.stringify(data.info)!==JSON.stringify(info)) throw new Error("package mismatch")
const model=baseline(data,digest)
const raw=JSON.stringify(model,null,2)+"\n"
if (raw!==local("model.json")) throw new Error("model mismatch")
if (mode==="model") process.stdout.write(raw)
else {
  const {processTest}=await import("./process.mjs")
  const result=await processTest(data,model)
  process.stdout.write(JSON.stringify({...result,package_sha256:info.packet_sha256,
    model_sha256:digest(raw)},null,2)+"\n")
}
