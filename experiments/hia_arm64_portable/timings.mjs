// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Timing inputs must be authenticated by the caller. The HIA tool counts observations.
function pairedWire(rows, index, margin) {
  if (!Array.isArray(rows) || rows.length !== 384 || !Number.isInteger(index) || index < 0 || index >= 16 ||
      !Number.isInteger(margin) || margin < 50000 || margin > 999999) throw new Error("context")
  const seeds = [67103327,61030869,2039417,68012101]
  const packet = new Uint8Array(6160)
  packet.set(Array.from("HIATRL01", c => c.charCodeAt(0)))
  const view = new DataView(packet.buffer)
  view.setBigUint64(8,BigInt(margin),true)
  let pos = 16
  const sample = x => Number.isInteger(x) && x > 0 && x <= 0xffffffff
  for (let g = 0; g < 4; g++) {
    const group = rows.slice(g*96,(g+1)*96)
    const seen = new Set()
    for (let run = 0; run < group.length; run++) {
      const [seed, round, order, variant, input, cases] = group[run]
      if (seed !== seeds[g] || round !== run || !Number.isInteger(order) || order < 0 || order > 3 ||
          !Number.isInteger(variant) || variant < 0 || variant >= 24 || !sample(input) ||
          cases.length !== 16) throw new Error("paired row")
      seen.add(order*24+variant)
    }
    if (seen.size !== 96) throw new Error("incomplete link-order group")
    group.sort((a,b) => a[2]-b[2])
    for (const row of group) {
      const [trial,rust,cpp,prior] = row[5][index]
      if (![trial,rust,cpp,prior].every(sample)) throw new Error("time")
      view.setBigUint64(pos,BigInt(row[2]),true)
      view.setUint32(pos+8,trial,true)
      view.setUint32(pos+12,prior,true)
      pos += 16
    }
  }
  return packet
}

export {pairedWire}
