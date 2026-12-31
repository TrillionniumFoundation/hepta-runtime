// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Optional in-memory HIA replay. Native generation does not require this file.
import {readFileSync} from "node:fs"
import {createHash} from "node:crypto"
import {threeBufferProgram} from "../hia_arm64_portable/portable.mjs"
import {referenceObject} from "../hia_portable_objects/reference.mjs"

function test(source, original, current, sha) {
  const need = ok => { if (!ok) throw Error("cross leaf replay") }
  need(sha(source) === "d32b8b929bc4e1ebc1e4d33798f88d35f64e467205ee5b4c0d66288bb3beb24f")
  need(sha(original) === "23c69a170bb02611a41d059c68f464de5316164cae10a6e8042cfbae7096d270")
  need(sha(current) === "ebe1f940fd1b52cf8c6027d047e29cf4d134cdd5fb64243e3fb01132b35b20d3")
  const run = threeBufferProgram(source), old = JSON.parse(original), fresh = JSON.parse(current)
  const frame = (target, shape, m, b) => Uint8Array.of(85,56,76,69,65,70,48,49,target,shape,m,b,0,0,0,0)
  const call = (input, size=512) => run(input,size,1000,0,true,new Uint8Array(size).fill(165))
  let controls = 0, matches = 0
  for (const [input, cap] of [
    [new Uint8Array(0),512], [frame(3,0,3,0).slice(0,15),512],
    [Uint8Array.of(...frame(4,0,3,0),0),512], [frame(4,0,3,0),511],
    [frame(3,0,3,0),0], [frame(4,1,1,0),512], [frame(5,0,3,0),512],
  ]) {
    const r = call(input,cap)
    need(r.n === 4294967295 && r.out.every(x=>x === 165))
    controls++
  }
  const eq = (x,y) => x.length === y.length && x.every((c,i)=>c === y[i])
  const rows = new Map()
  for (const [name,entry] of Object.entries(fresh)) {
    const m = entry.proposal.multiplier, shape = Number(entry.proposal.shape === "square")
    rows.set(shape+"/"+m, [old[name],entry])
  }
  for (let i = 0; i <= 256; ++i) {
    const m = i % 256, s = Number(i === 256)
    for (const bias of [0,1,127,255]) {
      const outputs = []
      for (const target of [0,3,4]) {
        const r = call(frame(target,s,m,bias),528)
        need(r.n > 64 && r.n <= 496 && r.out.slice(512).every(x=>x === 165))
        outputs.push(r.out.slice(0,r.n))
      }
      const [linux, android, win] = outputs
      need(eq(linux,android))
      const v = new DataView(linux.buffer)
      const table = v.getUint32(40,true)
      const size = v.getUint32(table+96,true)
      need(size >= 8 && size <= 20 && size % 4 === 0)
      const words = Array.from({length:size/4}, (_,j)=>v.getUint32(64+j*4,true))
      need(eq(win,referenceObject(4,"calc",words)))
      const example = rows.get(s+"/"+m)
      if (example && bias === 0) {
        const expected = [example[0].objects["aarch64-unknown-linux-gnu"],
                          example[1].objects["aarch64-linux-android"],
                          example[1].objects["aarch64-pc-windows-msvc"]]
        need(outputs.every((b,j)=>b64(b) === expected[j]))
      }
      matches++
    }
  }
  return {controls, matches, objects:3*matches}
}

const b64 = bytes => Buffer.from(bytes).toString("base64")
const sha = s => createHash("sha256").update(s).digest("hex")
const read = key => readFileSync(new URL(key,import.meta.url),"utf8")
console.log(test(read("leaf.hepta"),read("../hia_u8_leaf/objects.json"),read("objects.json"),sha))
