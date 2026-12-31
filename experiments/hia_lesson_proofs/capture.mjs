// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Re-read the fixed Hepta lessons and recorded objects as data only.
import {readFileSync} from "node:fs"
import {resolve} from "node:path"
import {createHash} from "node:crypto"

const [root,location,name,...extra] = process.argv.slice(2)
const pins = {
  "inc": [
    "b0ffc2edbf1b0bffb8eb998eb42afc6de81f3fb921e3c756c9dcc975c81c96be",
    "0ab6ce62c320f5454b8f9cfe0611e5c9ce31e33678f0cb078c40c5f0fc54c397"
  ],
  "dec_sat": [
    "791e58daf6baeb4c796b5179c8740d1ba5d8309e3797870d922aee5e1bdfb342",
    "27ef785395cbbb6ddd82bb17bc24eab3d6879e95691046c962309b5e7926fe43"
  ],
  "double_plus_one": [
    "e0e496b3a2ac3e599d829f496b51d14a479e72cd9f59904edf6a3d438ebf9661",
    "3b5a960dc2b8b2354ab5f3ef6d360e0807296a028ff8168197415e2790b7333c"
  ]
}
function need(ok, why) {
  if (!ok) throw Error(why)
}
function hash(buf) {
  return createHash("sha256").update(buf).digest("hex")
}
function read(path,expected) {
  const data=readFileSync(path)
  need(hash(data)===expected,"unexpected "+path)
  return data
}
function lesson(key) {
  const text=readFileSync(resolve(root,"experiments/hia_v2_examples/"+key+".v2.hepta"),"utf8")
  const data=Buffer.from(key==="double_plus_one" ? text :
    text.replace(/^hia-asm\.v2 hepta\.hia\.program\.v8 ([^\n]+)\n/,
                 "hia-asm.v2 hepta.hia.program.v9 $1\nexports("+key+")\n"))
  need(hash(data)===pins[key][0],"exported "+key)
  return data
}

need(root && location && !extra.length,"node capture.mjs HEPTA OBJECTS | HEPTA --frame NAME")
if (location==="--frame") {
  need(Object.hasOwn(pins,name),"unknown lesson")
  process.stdout.write(Buffer.concat([Buffer.from("aarch64-unknown-linux-gnu\n"),lesson(name)]))
} else {
  need(name===undefined,"unexpected argument")
  const library=new URL("../hia_arm64_portable/portable.mjs",import.meta.url)
  read(library,"5f30ba62843bf920cbb7c9c440defd969f4e8da6afb13da04d46c532f4c39d19")
  const {threeBufferProgram}=await import(library)
  function tool(file,pin) {
    return threeBufferProgram(read(resolve(root,"examples/hia_bootstrap",file+".hepta"),pin).toString())
  }
  const parse=tool("assembly_core_frontend","645052056e0678a871a88e35fe2423c7ab06530bb4a30e95668e7445fd08fc2e")
  const expand=tool("assembly_v2_frontend","ef9a3980d0025299bddd42739472308ac8fea8a5c4cc0a233432a376d0bb09ad")
  const admit=tool("core_admission","24feca81c641dadd527b09826e89d9f906386cadfdfe24d72ea5d4ccf5b5aab3")
  function run(fn,bytes,work) {
    const {out,n}=fn(bytes,1<<20,10000000,work,true)
    need(n>0 && n<=out.length,"frontend refusal")
    return Buffer.from(out.slice(0,n))
  }
  const record={}
  for (const [key,[,pin]] of Object.entries(pins)) {
    const v2=lesson(key), wire=run(parse,v2,65536)
    need(wire.equals(run(parse,run(expand,v2,128),65536)),"Core mismatch")
    need(admit(wire,8<<20,10000000,8<<20,true).n===0,"Core admission")
    const data=read(resolve(location,key+".exp.o"),pin)
    record[key]={object_base64:data.toString("base64"),core:JSON.parse(wire.toString())}
  }
  const output=JSON.stringify(record,null,2)+"\n"
  need(hash(output)==="04ee94f6b831b5927a5b4dbd38777711333faf27762b2f6dbc37f6851d9d802f","record drift")
  process.stdout.write(output)
}
