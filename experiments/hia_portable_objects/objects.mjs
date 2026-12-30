// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {threeBufferProgram} from "../hia_arm64_portable/portable.mjs"

const targets = Object.freeze(["aarch64-unknown-linux-gnu","aarch64-linux-android",
                               "arm64-apple-macos13","arm64-apple-ios16.0","aarch64-pc-windows-msvc"])

// Source must come from the pinned checkout. The VM produces the entire object.
// No output bytes are executed, patched, prefixed or interpreted as commands.
function objectAssembler(source) {
  if (typeof source !== "string" || source.length !== 77362) throw new TypeError("tool size")
  const invoke = threeBufferProgram(source)
  return (target,plan) => {
    if (!targets.includes(target)) throw new TypeError("unsupported target")
    if (typeof plan !== "string" || plan.length > 4096 || /[^\x00-\x7f]/.test(plan))
      throw new TypeError("ASCII plan up to 4096 bytes")
    const request = Uint8Array.from(target+"\n"+plan, ch => ch.charCodeAt(0))
    const result = invoke(request)
    if (!result.rejected && !result.bytes.length) throw new Error("empty object")
    return result
  }
}

export {objectAssembler,targets}
