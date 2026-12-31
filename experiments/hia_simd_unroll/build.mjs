// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync,writeFileSync} from "node:fs"
import {fileURLToPath} from "node:url"
import {createHash} from "node:crypto"
import {execFileSync} from "node:child_process"
import {resolve} from "node:path"
import {driver,registry,reader,checks} from "./adapt.mjs"
import {produce} from "./produce.mjs"

const pins={
  "analyze.mjs": "676037bb81710047650aab4318bb3589d016844814b4e5fb974cd6cdec347973",
  "bench.cpp": "96f5bae00a0e710585c1681d023e86e722d26907991668254d260b9af4c2c9c7",
  "bench.sh": "7bb4837b4010620a27f8e5e2aa87afb94cdcdaaf3be2763be5c2ec1ead0efea0",
  "generate.mjs": "94bd36cab788478b768890a2cb9fe3034465bd83ede729a3e09474409ef76df0",
  "prepare.mjs": "bf4d910764cd8d7cc5d020033b49bc551032bac0cb3ef4a7b9a76019c1b12cb8",
  "verify.mjs": "b4a69cbd25183a21e7156a8a9dbe2727fd69cd1e5d67ca3c508c4133538017cc"
}
const [mode,o,b,...rest]=process.argv.slice(2)
const need=(v,msg)=>{if(!v) throw Error(msg)}
const bench=mode==="bench"
need(!rest.length && (bench ? o && b : !o && ["test","source"].includes(mode)),
  "node build.mjs test|source|bench OBJECT_DIR BINDINGS")
const digest=s=>createHash("sha256").update(s).digest("hex")
const here=p=>fileURLToPath(new URL(p,import.meta.url))
const text=p=>readFileSync(here(p),"utf8")
const shared=name=>here("../hia_simd_timing/"+name)
const base={}
for (const [name,pin] of Object.entries(pins)) {
  base[name]=readFileSync(shared(name),"utf8")
  need(digest(base[name])===pin,"benchmark source "+name)
}
const orig=p=>text("../hia_arm64_neon/"+p)
const object=name=>readFileSync(resolve(o,name+".o"))
const result=produce(orig("vector.hepta.inc"),orig("plans.json"),
  bench?readFileSync(b,"utf8"):orig("bindings.json"),digest,bench?object:undefined)
const actual=JSON.stringify(result.report)+"\n"
need(actual===text("receipts.json"),"candidate receipts")
if (!bench) {
  process.stdout.write(mode==="test"?actual:result.assembly)
} else {
  // The original preparer verifies and copies only the baseline objects.
  execFileSync(process.execPath,[shared("prepare.mjs"),o,b,process.cwd()],{stdio:"inherit"})
  const write=(p,s)=>writeFileSync(p,s,{flag:"wx"})
  const verified=JSON.parse(readFileSync("verified.json","utf8"))
  write("unroll.hepta.inc",result.assembly)
  for (const {name,obj,input,words} of result.generated) {
    write(name+".o",obj)
    write(name+".plan",input)
    verified.verified.find(v=>v.key===name.slice(9))[name.slice(0,2)]=words
  }
  write("suite.json",JSON.stringify(verified,null,2)+"\n")
  write("all.inc",registry(readFileSync("registry.inc","utf8")))
  write("bench.cpp",driver(base["bench.cpp"]).replace('"registry.inc"','"all.inc"'))
  write("verify.mjs",reader(base["verify.mjs"]).replace('"verified.json"','"suite.json"'))
  write("analyze.mjs",checks(base["analyze.mjs"]))
  const shell=base["bench.sh"]
  const commands=shell.slice(shell.indexOf("cpu=$(python3"))
    .replace("registry.inc *.o","all.inc unroll.hepta.inc verify.mjs analyze.mjs driver.sh *.o")
    .replace("cpp.o rust.o -o timing","u2_batch_*.o u4_batch_*.o cpp.o rust.o -o timing")
    .replace('node "$D/verify.mjs"',"node verify.mjs")
    .replace('node "$D/analyze.mjs"','node "$D/report.mjs"')
    .replace("timing verified.json","timing suite.json decision.json")
  write("driver.sh",'set -euo pipefail\nD=$1\n'+commands)
}
