// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync,writeFileSync,mkdirSync} from "node:fs"
import {createHash} from "node:crypto"
import {resolve} from "node:path"
import {generate,items} from "../hia_simd_timing/generate.mjs"
import {registry,driver} from "../hia_simd_unroll/adapt.mjs"
import {objects} from "./objects.mjs"

const [root,dir,...rest]=process.argv.slice(2)
if (!root || !dir || rest.length) throw Error("node stage.mjs HEPTA_ROOT NEW_RESULT_DIR")
const read=p=>readFileSync(new URL(p,import.meta.url),"utf8")
const hash=x=>createHash("sha256").update(x).digest("hex")
const base=p=>read("../hia_arm64_neon/"+p)
const bindings=base("bindings.json")
const shift=readFileSync(resolve(root,"experiments/hia_arm64_leaf_shift/shift.hepta.inc"),"utf8")
const payload=objects(base("vector.hepta.inc"),base("plans.json"),bindings,read("bridge.hepta.inc"),shift,hash)
const controls=generate(read("../hia_flow_plans/controls.cpp"),read("../hia_flow_plans/controls.rs"))
const files={"loops.cpp":controls["loops.cpp"],"loops.rs":controls["loops.rs"],
  "bench.cpp":driver(read("../hia_simd_timing/bench.cpp")).replace('"registry.inc"','"all.inc"'),
  "all.inc":registry(controls["registry.inc"])}
const verified=items.map(([key,arity])=>{
  const name="hia_batch_"+key
  const {words,objects:[linux]}=JSON.parse(bindings).cases.find(v=>v.name===name)
  return {name,key,arity,bytes:linux.bytes,object:linux.sha256,text:linux.text,words,
    u2:payload["u2_batch_"+key].words,u4:payload["u4_batch_"+key].words}
})
files["suite.json"]=JSON.stringify({bindings:hash(bindings),verified},null,2)+"\n"
const raw=JSON.stringify({files,payload})+"\n"
if (hash(raw)!=="602e472f58da93f5f8c55162ca32e6fd6c285ece6bb37a5f4480b1ad5c76ed0e") throw Error("stage identity")
mkdirSync(dir,{mode:0o700})
writeFileSync(resolve(dir,"inputs.json"),raw,{flag:"wx",mode:0o600})
writeFileSync(resolve(dir,"compile.py"),read("compile.py"),{flag:"wx",mode:0o600})
console.log(hash(raw))
