// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Independent replay of the exact HIA source. Output, if requested, is an inert record stream.
import {readFileSync, writeFileSync} from "node:fs"
import {createHash} from "node:crypto"
import {threeBufferProgram} from "../hia_arm64_portable/portable.mjs"

function replay(source, report, sha, accept) {
  const need = ok => { if (!ok) throw Error("cross-assembly record mismatch") }
  need(sha(source) === "5c1eccc2c860547149f4a4969bb8e4c4a23da3c6c19390726cc64e2bff6c74ca")
  need(sha(report) === "b4e2a182c6e305066afe0a513d8851625f68667ec1d96f5cbbbb9f5b7bf049bf")
  const expected = JSON.parse(report)
  const run = threeBufferProgram(source)
  const packet = (abi, k, b) => Uint8Array.of(85,56,88,54,52,48,48,49,abi,
                                                Number(k === 256), k & 255, b, 0,0,0,0)
  let index = 0, records = 0, bytes = 0
  for (let base = 0; base <= 256; base += 8) {
    const block = new Uint8Array(4096*508)
    let pos = 0
    for (let k = base; k < Math.min(base+8,257); ++k) {
      for (let b = 0; b < 256; ++b) {
        for (const abi of [0,1]) {
          const raw = packet(abi,k,b)
          const r = run(raw,512,1000,64,true)
          need(abi === 0 ? r.n === 480 || r.n === 488 : r.n === 94 || r.n === 102)
          block.set(raw,pos)
          new DataView(block.buffer).setUint32(pos+16,r.n,true)
          block.set(r.out.subarray(0,r.n),pos+20)
          pos += 20+r.n
          ++records
        }
      }
    }
    const part = block.subarray(0,pos)
    need(sha(part) === expected.chunks[index++])
    accept(part,bytes)
    bytes += pos
  }
  need(index === 33 && records === 131584 && bytes === expected.archiveBytes)
  return {chunks:index, records, bytes}
}

const sha = b => createHash("sha256").update(b).digest("hex")
const read = name => readFileSync(new URL(name,import.meta.url),"utf8")
const report = read("grid.json")
const file = process.argv[2]
if (process.argv.length > 3) throw Error("node portable.mjs [NEW_STREAM]")
const stream = new Uint8Array(41424464)
const result = replay(read("../hia_u8_x64_leaf/leaf.hepta"), report, sha,
                      (part,offset) => stream.set(part,offset))
const digest = sha(stream)
if (digest !== JSON.parse(report).archiveSHA256) throw Error("archive")
if (file !== undefined) writeFileSync(file,stream,{mode:0o600,flag:"wx"})
console.log(JSON.stringify({...result,sha256:digest}))
