// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Deterministic in-memory checks. Never persist or load the returned images.
export function need(test, reason) {
  if (!test) throw new Error(reason)
}

export function bytes(...parts) {
  const arrays = parts.map(item => {
    if (typeof item === "string") {
      need(!/[^\x00-\x7f]/.test(item), "ASCII fixture")
      return Uint8Array.from(item, c => c.charCodeAt(0))
    }
    if (typeof item === "number") return new Uint8Array(item)
    need(item instanceof Uint8Array, "byte array")
    return item
  })
  const result = new Uint8Array(arrays.reduce((n, a) => n + a.length, 0))
  let offset = 0
  for (const a of arrays) {
    result.set(a, offset)
    offset += a.length
  }
  return result
}

function words(...items) {
  const result = bytes(8 * items.length)
  const v = new DataView(result.buffer)
  items.forEach((x, i) => v.setBigUint64(8*i, BigInt(x), true))
  return result
}

const same = (a, b) => a.length === b.length && a.every((x, i) => b[i] === x)
const align = (n, unit) => Math.ceil(n/unit) * unit
const sample = (n, j, k) => Uint8Array.from({length:n}, (_, i) => 65 + (5*j + 11*k + 7*i) % 26)
const mask = n => new Uint8Array(n + 19).fill(90, n)

// Pins of invariant regions from a separate literal-data interpretation.
// They check identity only. The instruction bytes are opaque to these tests.
const pins = {
  270: [[176, 16832, "655d5cca6facd7becd0f7b47638ea740d3be11dd149948adbbfde00c5add5140"],
        [16944, 16960, "651eca8476a203be623d7adc6a4a827f94a6659b12148d0f478a3d05dd477959"]],
  285: [[176, 8912, "31b8f60591de729971dfe64906c063e8e5409bc41173acc4512d538c634d2458"]],
  605: [[176, 864, "8162d62a094121555249430cf93ca1f8e7bc1fd1e3296180a2c3bee967aae26b"],
        [1016, 14245, "1d0801cdf9bdb7b9988483d9097f87993828c895b4bb2b37f7da34a265ba91b0"]],
  664: [[176, 5216, "7a1f22c5fcfbfb8c6415a5e90f79de70c7d20bbd41028468971d191729ec2e56"]],
  671: [[176, 8656, "4220a2e72e2268fe85e6206a21589e983dfed9f3c433a1e04f0e96d521bc3d92"]],
  774: [[176, 8752, "6ca32763d3fe40b9982cfb18a2c5ba29ac23cd90ef3e7f0ddcb41291f99e614f"]],
}

// Fixed ELF64 header and two program headers expressed as LE fields.
function header(n) {
  return words(0x010102464c457fn, 0, 0x1003e0002n, 0x4000b0, 64, 0, 0x38004000000000n, 2,
               0x500000001n, 0, 0x400000, 0x400000, n, n, 4096,
               0x66474e551n, 0, 0, 0, 0, 0, 16)
}

export function verifyImage(digest, id, fixture, result) {
  const {n, regions, scratch} = fixture
  const out = result.output
  need(result.result === n && same(result.scratch, scratch), "result length or scratch")
  need(out.length === n+19 && out.subarray(n).every(v => v === 90), "output tail")
  const coverage = []
  for (const [a, b, expected] of pins[id]) {
    need(digest(out.subarray(a,b)) === expected, "fixed data")
    coverage.push([a,b])
  }
  for (const [a, part] of [[0, header(n)], ...regions]) {
    const b = a + part.length
    need(same(out.subarray(a,b), part), "serialized region " + a)
    if (b > a) coverage.push([a,b])
  }
  let cursor = 0
  for (const [a,b] of coverage.sort((x,y) => x[0]-y[0])) {
    need(cursor === a && a < b, "overlap or gap")
    cursor = b
  }
  need(cursor === n, "unchecked suffix")
}

function batch(k) {
  const sizes = [1,2,7,8,9,15,16,17,31,32,33,63,64,65]
  const widths = sizes.map((_, j) => sizes[(j+3*k)%14])
  widths[0] += k*3
  widths[13] += k*23
  const payload = bytes(...widths.map((n,j) => sample(n,j,k)))
  const table = words(...widths)
  return {input:bytes("HFBTPK01",table,payload), n:16960+payload.length, scratch:bytes(4096),
          regions:[[16832,table],[16960,payload]]}
}

function view(k) {
  const widths = Array.from({length:17}, (_, j) => 1 + ((7*j + 19*k)%35))
  const payloads = widths.map((n,j) => sample(n,j,k))
  const refs = [], regions = [], scratch = bytes(4096)
  let n = 14245, pos = 152
  for (const [j,payload] of payloads.entries()) {
    const target = align(n,16)
    regions.push([n,bytes(target-n)], [target,payload])
    scratch.set(words(pos,target), 16*j)
    refs.push(0x400000+target)
    pos += payload.length
    n = target+payload.length
  }
  // The second piece occurs three times in the public pointer table.
  regions.push([864,words(refs[0],refs[1],refs[1],...refs.slice(1))])
  return {input:bytes("HVCLELF2", words(17,...widths), ...payloads), n, regions, scratch,
          partial:scratch.slice().fill(0,16*16)}
}

function compose(id, k, replies) {
  const base = id === 285 ? 8912 : 8752
  const payloads = replies ?? [[1],[15,16,17],[31,32,33,8]][k].map((n,j) => sample(n,j,k))
  const parts = [], regions = [], scratch = bytes(4096)
  let pos = 32, memory = 16859136, n = base + 64 + 128*payloads.length
  for (const [j,body] of payloads.entries()) {
    const label = sample(64, j+20, k)
    const [left,right,flags] = j ? [32+j,65+j,0] : [8388608,8388608,1]
    const size = 4096+j
    parts.push(bytes(words(body.length,left,right,size,flags,0,0,0), label, body))
    const row = bytes(words(n,body.length,left,right,memory,size,flags,0), label)
    const end = n+body.length
    regions.push([base+64+128*j,row], [n,body], [end,bytes(align(end,16)-end)])
    scratch.set(words(pos,n,memory), 2048+64*j)
    memory += align(size,4096)+4096
    pos += 128+body.length
    n = align(end,16)
  }
  regions.push([base,bytes("HIAMOD01",words(payloads.length,0,memory,128,16859136,0,0))])
  return {input:bytes("HIABND01",words(payloads.length,0,0),...parts), n, regions, scratch,
          partial:scratch.slice().fill(0,2048+64*(payloads.length-1))}
}

function fixed(id, k, nested) {
  const isWorker = id === 671
  const sizes = isWorker ? [106747,193819,317502,35336,194298] : [226033,262876,297702,856378]
  const prefix = isWorker ? bytes("HBPWPK01",words(...sizes)) : bytes("HBLPPK01",words(...sizes,0))
  if (!isWorker) need(nested?.length === sizes[3], "nested worker size")
  const pieces = sizes.map((n,j) => !isWorker && j === 3 ? nested : sample(n,j,k))
  const regions = []
  let n = isWorker ? 8656 : 5216
  for (const body of pieces) {
    const pos = align(n,16)
    regions.push([n,bytes(pos-n)], [pos,body])
    n = pos+body.length
  }
  return {input:bytes(prefix,...pieces), n, regions, scratch:bytes(4096)}
}

function registry(invoke) {
  // Independent typed-key map. Only a byte table exists; no task is launched.
  let state = bytes(4096), count = 0, pos = 256
  const model = bytes(4096), keys = new Map(), replies = []
  model.set(bytes("HRTKST02",words(15,1)))
  model.set(words(256),72)
  model.set(words(1),120)
  const changes = [[1,7],[1,"7"],[1,-61],[1,7],[2,"7"],[2,"7"],[2,-61],[2,7]]
  let input
  for (const [index, [op,key]] of changes.entries()) {
    const seq = index+1
    const tag = typeof key === "string" ? 2 : 1
    const body = bytes(JSON.stringify(op === 1 ? key : {requestId:key}))
    const raw = bytes(JSON.stringify(key))
    input = bytes("HRTKRQ02",words(op,15,0,0,0,256+body.length,0),"HRCJR001",words(op),240,body)
    let code = 0, num = 0, flags = 0
    if (op === 1) {
      input.set(words(tag),104)
      input.set(words(256,body.length),144)
      const span = align(112+body.length,8)
      count++
      if (keys.has(key)) model.set(words(0),keys.get(key).pos+16)
      model.set(words(span,count,1),pos)
      model.set(words(tag,body.length),pos+64)
      model.set(body,pos+112)
      keys.set(key,{pos,num:count})
      pos += span
      code = 1
      num = count
      flags = 1
    } else {
      input.set(words(101),80)
      input.set(words(256,body.length),240)
      model.set(words(320+body.indexOf(58)+1,raw.length,tag),128)
      const row = keys.get(key)
      if (!row) code = 3
      else {
        model.set(words(0,1),row.pos+16)
        model.set(words(1),row.pos+56)
        keys.delete(key)
        code = 2
        num = row.num
        flags = 34
      }
    }
    model.set(words(count+1),16)
    model.set(words(keys.size,count,0,count,pos),40)
    model.set(words(seq),88)
    const expected = bytes("HRTKRS02",words(code,15,num,0,0,flags,0,keys.size,count,0,count,
                                         pos,0,0,0,0,seq,0,0,0,1,0,0))
    const role = seq === 4 || seq === 6 ? "control" : "positive"
    const observed = invoke(540,"key-"+seq,role,input,bytes(192),state)
    need(observed.result === 192 && same(observed.output,expected) && same(observed.scratch,model),
         "unexpected table at transition " + seq)
    state = observed.scratch
    replies.push(observed.output)
  }
  need(keys.size === 0, "remaining keys")
  const observed = invoke(540,"truncated","reject",input.slice(0,-1),bytes(192),state)
  need(observed.result === 0xffffffff && !observed.output.some(Boolean) && same(observed.scratch,state),
       "truncated table packet")
  return replies
}

export function exercise(invoke, digest) {
  function check(id, label, fixture) {
    const {input,n} = fixture
    const observed = invoke(id,label,"positive",input,mask(n),bytes(4096))
    verifyImage(digest,id,fixture,observed)
    const controls = [["short",input.slice(0,-1),n,0xffffffff], ["size",input,n-1,0xfffffffe]]
    for (const [name,data,cap,code] of controls) {
      const check = invoke(id,label+"-"+name,"reject",data,bytes(cap),bytes(4096))
      need(check.result === code && check.output.every(x => x === 0), "rejection " + name)
      // First pass offsets survive capacity failure. Truncation leaves only the earlier offsets.
      const expected = name === "short" ? fixture.partial ?? bytes(4096) : fixture.scratch
      need(same(check.scratch,expected), "rejection scratch " + name)
    }
    return observed.output.subarray(0,n)
  }
  for (let k=0; k<3; k++) {
    check(270,"table-"+k,batch(k))
    check(605,"view-"+k,view(k))
  }
  const replies = registry(invoke)
  for (let k=0; k<4; k++) {
    const data = k === 3 ? replies : undefined
    const a = compose(285,k,data), b = compose(774,k,data)
    need(same(a.input,b.input), "different bundle inputs")
    const label = data ? "registry" : "bundle-"+k
    const current = check(285,label,a)
    const historical = check(774,label,b)
    const count = data ? replies.length : [1,3,4][k]
    const starts = 64+128*count
    need(current.length === historical.length+160 &&
         same(current.subarray(8912+starts), historical.subarray(8752+starts)), "bundle body")
  }
  for (let k=0; k<2; k++) {
    const nested = check(671,"worker-"+k,fixed(671,k))
    check(664,"port-"+k,fixed(664,k,nested))
  }
}
