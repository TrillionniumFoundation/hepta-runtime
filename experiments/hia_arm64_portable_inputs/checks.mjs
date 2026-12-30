// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Small instruction and evidence checks independent of the seven Runtime paths.
import {threeBufferProgram} from "./core8.mjs"
import {bytes, need} from "./fixtures.mjs"
import {preflight, verifyPrior} from "./preflight.mjs"

const probeProgram = `hia-asm.v1 hepta.hia.program.v8 buffer_checks
fn f0(v0:readbuf,v1:mutbuf,v2:mutbuf) -> (u32) effects(read,write,trap) entry(b0)
block b0(v0:readbuf,v1:mutbuf,v2:mutbuf)
  v3:usize = const() {"value":0}
  v4:usize = const() {"value":1}
  v5:usize = const() {"value":4}
  v6:u8 = const() {"value":97}
  _ = buffer.fill_range(v2,v3,v5,v6)
  _ = buffer.copy_range(v1,v0,v3,v3,v5)
  _ = buffer.move_within(v1,v4,v3,v5)
  v7:u8 = buffer.load(v1,v3)
  v8:u8 = bit.xor(v7,v6)
  _ = buffer.store(v2,v4,v8)
  v9:u32 = const() {"value":5}
  ret(v9)
end
`
export function checks(digest) {
  const run = threeBufferProgram(probeProgram)
  const before = bytes("ABCD"), output = bytes("....."), work = bytes("zzzz")
  const observed = run(before,output,work,32)
  const equal = (a,b) => digest(a) === digest(b)
  need(observed.result === 5 && equal(observed.output,bytes("AABCD")), "move with overlap")
  need(equal(observed.scratch,bytes("a aa")), "scratch bytes")
  need(equal(before,bytes("ABCD")) && equal(output,bytes(".....")) && equal(work,bytes("zzzz")),
       "caller state")
  const cases = [
    ["input extent", () => run(bytes("abc"),output,work,32), "range"],
    ["output extent", () => run(before,bytes(4),work,32), "range"],
    ["work extent", () => run(before,output,bytes(3),32), "range"],
    ["input limit", () => run(bytes(2097153),output,work,32), "size"],
    ["output limit", () => run(before,bytes(2097153),work,32), "size"],
    ["work limit", () => run(before,output,bytes(4097),32), "size"],
    ["budget", () => run(before,output,work,1), "step limit"],
    ["read type", () => threeBufferProgram(probeProgram.replace("store(v2,", "store(v0,")), "invalid types"],
    ["input list", () => verifyPrior("",digest), "reference list digest"],
    ["source", () => preflight(() => probeProgram,digest), "source identity"]
  ]
  for (const [name,invoke,detail] of cases) {
    let matched = false
    try { invoke() } catch (err) { matched = err instanceof Error && err.message.includes(detail) }
    need(matched, "control " + name)
  }
  return {probeProgram:1, expectedErrors:cases.length}
}
