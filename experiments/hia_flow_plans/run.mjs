// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync,writeFileSync} from "node:fs"
import {createHash} from "node:crypto"
import {join,resolve} from "node:path"
import assert from "node:assert/strict"
import {checkedPlans} from "./emit.mjs"

const [root,out,...extra]=process.argv.slice(2)
if (!root || extra.length) throw Error("usage: node run.mjs HEPTA_ROOT [EMPTY_LINUX_OBJECT_DIR]")
const local=s=>readFileSync(new URL(s,import.meta.url),"utf8")
const sha=value=>createHash("sha256").update(value).digest("hex")
const flow="../hia_portable_flow_targets/"
const disk=local(flow+"results.json")
assert.equal(sha(disk),"b8032d783296385b04338ef8a163af9283d2e284794bda224f4809e3b5ff0bce")
const pins=JSON.parse(local(flow+"inputs.json"))
const alt=JSON.parse(local("../hia_portable_choice/inputs.json"))
for (const k of ["diagnose","trial","shift"]) pins[k]=alt[k]
const files={}
for (const [key,[path,id,size,digest]] of Object.entries(pins)) {
  const raw=readFileSync(resolve(root,path))
  assert.equal(raw.length,size)
  assert.equal(createHash("sha1").update("blob "+size+"\0").update(raw).digest("hex"),id)
  if (digest) assert.equal(sha(raw),digest)
  files[key]=raw.toString("utf8")
}
files.edit=local("../hia_platform_probe/z.hia")
const known=local("bindings.json")
assert.equal(sha(known),"5784d282b7b91eb47bfa97a5d06a5a2d301f231bb3fd2e633c5710ef7dc22b76")
const {report,payloads,controls}=checkedPlans(files,JSON.parse(disk),JSON.parse(local("plans.json")),sha)
assert.equal(JSON.stringify(report,null,2)+"\n",known)
assert.equal(payloads.length,25)
for (const {name,words,objects} of report.cases) {
  console.log("HIA-FLOW",name,objects[0].sizes,words.length*4,"bytes")
}
if (out) {
  for (const {name,typed,flow} of controls) {
    writeFileSync(join(out,"typed_"+name+".o"),typed,{flag:"wx"})
    writeFileSync(join(out,"flow_"+name+".o"),flow,{flag:"wx"})
  }
  const elf=payloads.filter(p=>p.target==="aarch64-unknown-linux-gnu")
  assert.equal(elf.length,5)
  for (const {name,bytes} of elf) writeFileSync(join(out,name+".o"),bytes,{flag:"wx"})
}
