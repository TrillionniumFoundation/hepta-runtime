// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {need,word} from "../hia_portable_platform/elf.mjs"
import {compile} from "../hia_portable_platform_frontend/pipeline.mjs"
import {inspect} from "./object.mjs"

// Untrusted bytes are never loaded as executable images. The deliberately
// malformed inputs below are only fed to the bounded in-memory object reader.
function controls(set,load) {
  const checks = []
  for (const i of [55,61,86,223]) {
    const row=set.rows[i], outputs=compile(set,i,load(row.path)).outputs
    let shape
    const lengths=[]
    for (const [j,b] of outputs.entries()) {
      const read=(raw,r)=>inspect(raw,j,r,set.digest)
      const x=read(b,row)
      if (j===0) shape=x.shape
      need(shape===x.shape,"target names "+i)
      lengths.push(x.code.length)
      function reject(input,r,reason) {
        try { read(input,r) }
        catch (e) {
          need(e.message.startsWith(reason),"wrong refusal "+e.message)
          return
        }
        throw Error("unexpected acceptance "+i+"/"+j)
      }
      reject(b.subarray(0,-1),row,"object identity")
      const wrong=b.slice()
      const v=new DataView(wrong.buffer,wrong.byteOffset,wrong.byteLength)
      const symbol = j<2 ? word(wrong,word(wrong,40)+152)+24 :
                     j<4 ? v.getUint32(216,true) : v.getUint32(8,true)+36
      wrong[symbol+(j<4 ? 4 : 16)] = 0
      const mutated={...row,objects:row.objects.slice()}
      mutated.objects[j]=set.digest(wrong)
      reject(wrong,mutated,j<2?"ELF visibility":j<4?"Mach-O visibility":"COFF visibility")
      reject(b,{...row,exports:["unexpected_public_name"]},"public names")
    }
    checks.push({id:i,shape,text_bytes:lengths,objects:5,denied:15})
  }
  return {checks,objects:20,denied:60,executed:false}
}

export {controls}
