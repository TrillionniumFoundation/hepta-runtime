// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {joinSource} from "../hia_call_targets/join.mjs"
import {apply} from "../hia_arm64_flags/flags.mjs"

// Preserve the checked HIA target names and container writers. Only the
// extended HIA parser and the x86 lowering functions change.
function link(arm,patch,x86,lower,digest) {
  const need=x=>{if(!x)throw Error("source binding")}
  const split=s=>s.trimEnd().split(/\n(?=fn f\d+\()/)
  const image=split(joinSource(arm,x86,digest))
  const flags=apply(arm,patch,"experiments/hia_arm64_leaf_shift/shift.hepta.inc")
  need(digest(flags)==="a23429fe4607bbe11da018db4e09fc23ef957ba6d1a9485b83c88fe31aa27ef1")
  const original=split(arm)
  split(flags).forEach((fn,i)=>{
    if (i===2 || i===4) image[i]=fn
    else need(original[i]===fn)
  })
  // f10 carries six register numbers in the low 24 bits and the spill
  // base signed displacement in bits 31:24. Restrict the input to 64 words.
  image[11]=image[11]
    .replaceAll(String(0xba9821),String(0x08ba9821))
    .replaceAll(String(0x981267),String(0xe8981267))
    .replace('{"value":448}','{"value":320}')
  const source=image.slice(0,12).join("\n")+"\n"+lower
  need(digest(source)==="ae12caf47e1ac9babc36caf77f0934ed122c0775e20247e00215b056bf10a4bb")
  return source
}
export {link}
