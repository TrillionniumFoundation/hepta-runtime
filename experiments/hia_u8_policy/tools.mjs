// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync,writeFileSync} from "node:fs"
import {join} from "node:path"
import {createHash} from "node:crypto"

const digest=b=>createHash("sha256").update(b).digest("hex")
const checks={
  choose:["choose.hepta",
    "394b591e204a4dd7215f823ceb27a17a94624ba7b80db4e68c7897bf94fd5864",
    "4fcdbd93cd34326361d2713f534f1e6159929a4b720e226071ee2ed81809eb9e",
    "b814dee0153803ca85c6e8a906621f7acb731d0adcd60922e6dd1f0267b7210c"],
  leaf:["../hia_u8_leaf/leaf.hepta",
    "c11ae03b54f877e308a3b4ea97daa2dd8933238cf460e8cf23aaf6693352d68f",
    "66fae60b6eca7d27187c436f84a57ea1950bbd4c395ce7396cacfdabe8b6f8b7",
    "09ef121352cdd023cb5b18b546c9b43be2044d4f506dd93be48b0b9ebd2f3979"],
  cross:["../hia_u8_leaf_cross/leaf.hepta",
    "d32b8b929bc4e1ebc1e4d33798f88d35f64e467205ee5b4c0d66288bb3beb24f",
    "df947e2f9b9b4bbb0ba7ab7d14e05f1ae7184b3a3d86dbab62ec910385b03b0d",
    "0f8b850ecd6d1196c81427fb9d52ac0703430f0cc2588a1283eff9b3a43949fa"],
  x64:["../hia_u8_x64_leaf/leaf.hepta",
    "5c1eccc2c860547149f4a4969bb8e4c4a23da3c6c19390726cc64e2bff6c74ca",
    "49153c1b985033aa03e949135d8b1330007cbe48dbce38dbbbb8e6b0df990a2c",
    "4fb89dfac5932fd84c755146b7d88525152dd8ff03dc097b794eb9b50e386491"]
}

export function extraTools(dir,build,tools) {
  const records={}
  for (const [key,[file,a,b,c]] of Object.entries(checks)) {
    const src=readFileSync(new URL(file,import.meta.url))
    if (digest(src)!==a) throw Error(key+" source")
    const core=tools.parse(src)
    if (digest(core)!==b || !tools.admit(core).equals(Buffer.alloc(8))) throw Error(key+" Core")
    const recovered=tools.render(core)
    if (!recovered.equals(src) || !tools.parse(recovered).equals(core)) throw Error(key+" render")
    const first=build(src),last=build(recovered)
    if (first.length!==65536 || !first.equals(last) || digest(last)!==c) throw Error(key+" image")
    const path=join(dir,key)
    writeFileSync(path,last,{flag:"wx",mode:0o400})
    if (!readFileSync(path).equals(last)) throw Error(key+" readback")
    records[key]={source:a,sourceBytes:src.length,core:b,coreBytes:core.length,image:c,bytes:last.length}
  }
  return records
}
