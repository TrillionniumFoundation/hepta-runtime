// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Standalone disposable local child. No transport or user-specified payloads.
import {existsSync,lstatSync,readFileSync,writeSync} from "node:fs"
import {basename,dirname,join} from "node:path"
import {performance} from "node:perf_hooks"
import {digest,previous} from "./pins.mjs"
import {mark,openStore} from "./sqlite.mjs"

const dir=process.cwd()
const {info}=previous()
const {recover}=await import("./protocol.mjs")
const {boundaries,conflicts,need}=await import("./scenarios.mjs")
const [mode,point,...extra]=process.argv.slice(2)
need(!extra.length && ["invoke","review","disabled","mismatch"].includes(mode),"scenario")
need(point==="normal" || (mode==="invoke" && (point==="race" ||
     boundaries.some(([where])=>where===point))),"cut")
need(basename(dirname(dir)).startsWith("hia-device-restart-") &&
     (basename(dir)==="race" || boundaries.some(([where])=>where===basename(dir))),"case path")
const privateDir=lstatSync(dir)
need(privateDir.isDirectory() && privateDir.uid===process.getuid() &&
     (privateDir.mode&0o077)===0,"private child directory")
const core=readFileSync(join(dirname(dir),"mix.core"))
need(digest(core)===info.core_sha256,"fixed Core")
const data={core,profiles:info.profiles}
const store=openStore(dir)
function checkpoint(label) {
  if (point===label) {
    // No finally/normal SQLite shutdown. Only this disposable child exits.
    writeSync(1,"cut "+label+"\n")
    process.kill(process.pid,"SIGKILL")
    throw new Error("kill not delivered")
  }
  if (point==="race" && label==="prepared") {
    // Let all four workers finish preparing the same ID before competing.
    writeSync(1,"prepared\n")
    const gate=new Int32Array(new SharedArrayBuffer(4)), start=performance.now()
    while (!existsSync(join(dir,"release"))) {
      need(performance.now()-start<20000,"gate timeout")
      Atomics.wait(gate,0,0,10)
    }
  }
}

function run(test) {
  return recover(store,data,digest,test,checkpoint,c=>mark(dir,c))
}

let output
try {
  output=mode==="mismatch"?conflicts.map(run):run(mode)
} finally {
  store.close()
}
process.stdout.write(JSON.stringify(output)+"\n")
