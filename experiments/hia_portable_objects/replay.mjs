// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// In-memory tests. No object is executed.

function replay(data,objectAssembler,targets,referenceObject,digest) {
  const need = (ok,message) => { if (!ok) throw new Error(message) }
  const equal = (a,b) => a.length === b.length && a.every((v,i) => v === b[i])
  const stringify = xs => Array.from(xs).join(",")
  const assemble = objectAssembler(data.source)
  const proofs = data.proofs
  const frame = Object.values(data.frame.bindings)
  const codes = new Set(), objects = new Set(), plans = new Set()
  const counts = targets.map(target => ({target,recorded:0,synthetic:0,bytes:0,rejected:0,maxSteps:0}))
  let positions = 0, checked = 0, mutations = 0, rejected = 0, steps = 0, largest = 0
  need(proofs.assembler === data.native.image && data.native.source ===
       "d3305ce40826059be99dd0d04f71fa4b39ac72f78483126294c641bee5ca4b49","Hepta tool")
  need(equal(targets,data.frame.targets) && targets.length === 5,"target order")

  function one(plan,symbol,words,history) {
    if (history) positions += words.length
    for (const [j,target] of targets.entries()) {
      // Nothing from the independent writer or stored bindings enters assemble().
      const actual = assemble(target,plan)
      const {bytes} = actual
      const expected = referenceObject(j,symbol,words)
      need(!actual.rejected && equal(bytes,expected),"object mismatch "+target+" "+symbol)
      const offset = j === 2 || j === 3 ? 320 : 64
      const view = new DataView(bytes.buffer,bytes.byteOffset,bytes.length)
      need(words.every((w,i) => view.getUint32(offset+i*4,true) === w),"instructions")
      if (history) {
        const binding = history.targets[target]
        need(binding.text_offset === offset && history.frame.targets[j][0] === offset &&
             history.frame.targets[j][1] === binding.object,"proof and frame ledgers")
        if (digest) need(digest(bytes) === binding.object,"native object digest")
        codes.add(stringify(words))
        objects.add(stringify(bytes))
        counts[j].recorded++
      } else counts[j].synthetic++
      for (const at of [0,offset,bytes.length-1]) {
        const changed = bytes.slice()
        changed[at] ^= 1
        need(!equal(changed,expected),"object comparison")
        mutations++
      }
      counts[j].bytes += bytes.length
      counts[j].maxSteps = Math.max(counts[j].maxSteps,actual.steps)
      steps += actual.steps
      largest = Math.max(largest,bytes.length)
      checked++
    }
  }

  for (const [mode,inputs] of [["prior",data.prior],["new",data.next]]) {
    need(Object.keys(inputs).length === 16,"input count")
    for (const [symbol,plan] of Object.entries(inputs)) {
      const proof = proofs.bindings[mode+"_"+symbol]
      const matched = frame.find(r => r.export === symbol && r.plan === proof.schedule)
      need(plan.startsWith("HIAREG02 2 "+symbol+"\n") && matched && matched.arity === 2 &&
           matched.words === proof.words.length,"registered plan")
      if (digest) need(digest(plan) === proof.schedule,"native plan digest")
      one(plan,symbol,proof.words.map(Number),{targets:proof.targets,frame:matched})
      plans.add(plan)
    }
  }
  need(proofs.schedules === 32 && checked === proofs.objects && positions === proofs.words &&
       codes.size === proofs.distinct_bodies && objects.size === proofs.distinct_objects,"history totals")

  // Independent instruction words for new names, immediates and boundary lengths.
  const ret = 0xd65f03c0
  function sample(arity,name,body,words) {
    one("HIAREG02 "+arity+" "+name+"\n"+body+"ret\n",name,words.concat(ret),null)
  }
  sample(1,"a","",[])
  sample(3,"long_name","add w0 w2 w1\n",[0x0b010040])
  sample(4,"alias4","sub w0 w3 w2\n",[0x4b020060])
  sample(5,"b".repeat(63),"mov w0 w4\n".repeat(128),Array(128).fill(0x2a0403e0))
  sample(6,"eight888","lit w9 305419896\n".repeat(128),
         Array.from({length:256},(_,i) => i%2 ? 0x72a24689 : 0x528acf09))
  for (const [value,word] of [[0,0x52800000],[65536,0x52a00020],[4294967295,0x12800000],
                              [0x1234ffff,0x12a00000+(0xedcb<<5)]])
    sample(1,"lit_"+value,"lit w0 "+value+"\n",[word])
  const shifts = {bic:0x0a210000,orn:0x2a210000,eon:0x4a210000,lslv:0x1ac12000,
                  lsrv:0x1ac12400,asrv:0x1ac12800,rorv:0x1ac12c00}
  for (const [op,word] of Object.entries(shifts)) sample(2,"shift_"+op,op+" w0 w0 w1\n",[word])

  const pair = "HIAREG02 2 pair\nadd w0 w0 w1\nadd.lsl w0 w0 w0 1\nadd.i w0 w0 10\nret\n"
  const bad = ["","a\n",pair.slice(0,-1),pair+"\n",pair+"ret\n",pair.replace("pair","1x"),
               pair.replace("pair","B".repeat(64)),pair.replace(" 2 "," 0 "),pair.replace(" 2 "," 7 "),
               pair.replace("REG02","REG01"),pair.replace("pair","a_.")]
  for (const body of ["add w2 w2 w1","sel.eq w0 w0 w1","tst.1 w0\nsel.hs w0 w1 w0","cmp w0 w2",
       "lsl w3 w0 32","lit w2 01","lit w0 4294967296","lit w0 -1","lit w6 0 ","lit w6 0\nmov w6 w7",
       "mov w10 w1","mov w0 w1 extra","add.i w0 w1 4096","add.lsl w0 w1 w0 32","neg w1 w1 2",
       "madd w1 w0 w0 w2","mul w0 w0 w9","ret","mov w0 w1\n".repeat(128)+"mov w0 w0",
       "cmp w0 w0\ntst.1 w0\nsel.hi w1 w0 w1","add w0 w1 w0\r","lit w0 ","mov  w0 w1","add.lslx w0 w0 w1 3"])
    bad.push("HIAREG02 2 pair\n"+body+"\nret\n")
  for (const op of Object.keys(shifts)) bad.push("HIAREG02 2 bad\n"+op+" w8 w1 w8\nret\n")
  for (const [j,target] of targets.entries()) {
    for (const plan of bad) {
      const result = assemble(target,plan)
      need(result.rejected && !result.bytes.length,"rejected plan")
      counts[j].maxSteps = Math.max(counts[j].maxSteps,result.steps)
      counts[j].rejected++
      rejected++
      steps += result.steps
    }
  }
  let guards = 0
  for (const args of [["unknown",pair],[targets[0],"z".repeat(4097)],[targets[0],"非 ASCII"]]) {
    try { assemble(...args) } catch (err) { if (err instanceof TypeError) guards++ }
  }
  need(guards === 3 && bad.length === 42,"host guards and bad plans")
  return {format:"HIAREG02",generated_code_executed:false,recorded:{plans:32,distinct_plans:plans.size,
    word_positions:positions,objects:proofs.objects,distinct_objects:objects.size,distinct_bodies:codes.size},
    synthetic_plans:counts[0].synthetic,whole_object_matches:checked,changed_objects_detected:mutations,
    rejected_by_tool:rejected,host_guards:guards,max_output_bytes:largest,steps,targets:counts}
}

export {replay}
