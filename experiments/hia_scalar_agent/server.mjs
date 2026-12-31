// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync} from "node:fs"
import {resolve} from "node:path"
import {createHash} from "node:crypto"
import {once} from "node:events"
import {threeBufferProgram,portableTools} from "../hia_arm64_portable/portable.mjs"
import {objectAssembler} from "../hia_portable_objects/objects.mjs"
import {commandProgram} from "../hia_portable_multitarget/command.mjs"
import {merge} from "../hia_portable_multitarget/join.mjs"
import {derive,profile} from "../hia_portable_multitarget/derive.mjs"
import {service} from "./selection.mjs"
import {endpoint} from "./protocol.mjs"
import {framer} from "./frames.mjs"

const local=file=>readFileSync(new URL(file,import.meta.url),"utf8")
const sha=x=>createHash("sha256").update(x).digest("hex")
const [root,action="stdio",...rest]=process.argv.slice(2)
if (!root || !["stdio","modules","test"].includes(action) || rest.length)
  throw new Error("usage: node server.mjs HEPTA [stdio|modules|test]")

function read(path,id,n,hash) {
  const data=readFileSync(path)
  const git=createHash("sha1").update("blob "+data.length+"\0").update(data).digest("hex")
  if (data.length!==n || git!==id || (hash && hash!==sha(data))) throw new Error("Tool identity")
  return data.toString("utf8")
}

const folder="../hia_portable_multitarget/"
const adapter={}
for (const [k,[path,...pin]] of Object.entries(JSON.parse(local(folder+"runtime.json"))))
  adapter[k]=read(new URL(folder+path,import.meta.url),...pin)
if (local(folder+"command.mjs")!==derive(adapter["portable.mjs"]) ||
    local(folder+"profile.mjs")!==profile(adapter["scalar.mjs"])) throw new Error("Tool derivation")
const inputs=JSON.parse(local(folder+"inputs.json"))
const choice=JSON.parse(local("../hia_portable_choice/inputs.json"))
for (const name of ["diagnose","trial","shift"]) inputs[name]=choice[name]
const data={}
for (const [k,[path,...pin]] of Object.entries(inputs)) data[k]=read(resolve(root,path),...pin)
const commands={frontend:threeBufferProgram(data.frontend),command:commandProgram(merge(data,sha))}
const {diagnose}=portableTools(data.diagnose,data.trial)
const build=objectAssembler(data.shift)
let modules=null
if (action==="modules") {
  const {openModules}=await import("../hia_call_plans/agent.mjs")
  modules=openModules(root,read,sha)
}
const create=()=>endpoint(service({commands,diagnose,build},sha),modules)
const decoder=new TextDecoder("utf-8",{fatal:true})
const decode=b=>decoder.decode(b)

if (action==="stdio" || action==="modules") {
  const consume=framer(create(),decode)
  for await (const chunk of process.stdin) {
    for (const line of consume(chunk)) {
      if (!process.stdout.write(line)) await once(process.stdout,"drain")
    }
  }
} else {
  const {test}=await import("./test.mjs")
  const {frameTest}=await import("./frame_test.mjs")
  const result={calls:test(create(),sha),frames:frameTest(create,decode)}
  const report=JSON.stringify(result,null,2)+"\n"
  if (report!==local("./results.json")) throw new Error("Replay differs")
  process.stdout.write(report)
}
