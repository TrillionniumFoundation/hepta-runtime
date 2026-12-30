// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Native smoke tests for a closed set of reviewed fixtures. No external plans.
import {execFileSync} from "node:child_process"
import {createHash} from "node:crypto"
import {mkdtempSync,readFileSync,rmSync,writeFileSync} from "node:fs"
import {tmpdir,release,machine} from "node:os"
import {join,resolve} from "node:path"
import {fileURLToPath} from "node:url"
import assert from "node:assert/strict"

const [root,abi,...extra]=process.argv.slice(2)
const targets={
  "linux-x64":"x86_64-unknown-linux-gnu",
  "linux-arm64":"aarch64-unknown-linux-gnu",
  "darwin-arm64":"arm64-apple-macos13",
  "win32-x64":"x86_64-pc-windows-msvc",
  "win32-arm64":"aarch64-pc-windows-msvc"
}
if (!root || extra.length || !Object.hasOwn(targets,abi) || abi.split("-")[0]!==process.platform)
  throw new Error("usage: node probe.mjs HEPTA ABI (matching native host only)")
const triple=targets[abi], win=process.platform==="win32", arm=abi.endsWith("-arm64")
const reported=(win ? process.env.PROCESSOR_ARCHITEW6432 || process.env.PROCESSOR_ARCHITECTURE : machine()).toLowerCase()
assert.ok((arm ? ["arm64","aarch64"] : ["amd64","x86_64","x64"]).includes(reported),"host architecture "+reported)
const hepta=resolve(root), local=s=>fileURLToPath(new URL(s,import.meta.url))
const sha=b=>createHash("sha256").update(b).digest("hex")
const flow="../hia_portable_flow_targets/"
const snapshot=readFileSync(local(flow+"results.json"))
assert.equal(sha(snapshot),"b8032d783296385b04338ef8a163af9283d2e284794bda224f4809e3b5ff0bce")
const {rows}=JSON.parse(snapshot)
const scratch=mkdtempSync(join(tmpdir(),"hia-abi-"))
const options={cwd:scratch,timeout:120000,maxBuffer:2**21}
function fixedObject(row,family) {
  const record=row.outputs.find(r=>r.target===triple && r.family===family)
  assert.ok(record)
  const source=row.key==="edit" ? readFileSync(local("z.hia")) :
    readFileSync(join(hepta,"experiments","hia_portable_flow",row.key+".hepta"))
  assert.equal(sha(source),row.source[1])
  const result=execFileSync(process.execPath,[local(flow+"run.mjs"),hepta,"assemble",family,triple,row.name],
    {...options,input:source})
  assert.equal(result.length,record.size)
  assert.equal(sha(result),record.object)
  const path=join(scratch,family+"-"+row.name+(win?".obj":".o"))
  writeFileSync(path,result,{flag:"wx"})
  return path
}

function native(family) {
  const objects=rows.map(row=>fixedObject(row,family))
  assert.equal(objects.length,5)
  const app=join(scratch,family+(win?".exe":""))
  const src=local("probe.cpp")
  if (win) {
    execFileSync("cl.exe",["/nologo","/O2","/EHsc","/std:c++17",src,...objects,"/Fe"+app],
      {...options,stdio:["ignore","inherit","inherit"]})
  } else {
    execFileSync("c++",["-std=c++17","-O2",src,...objects,"-o",app],options)
  }
  const reply=execFileSync(app,[],{...options,timeout:30000}).toString("ascii").trim()
  assert.equal(reply,"cases=65536 calls=327680 checksum=c6a18805")
  console.log("HIA-ABI",abi,triple,family,release(),reported,reply)
}

// Self-compile a fixed CLI using generations that are byte-identical to
// the published standalone executable. No interpreter is invoked after g0.
function generations() {
  const source=readFileSync(join(hepta,"experiments","hia_a64_cli","cli.hepta"))
  assert.equal(sha(source),"83052f5315fb1c6b15fb8394a67bce5f743b729db273d7f1139ec948b7611e6d")
  const expected="eee46716f782ce94cf82179086a08351993fd23132c56c1a587801ed6d36ce2f"
  const first=execFileSync(process.execPath,[local("../hia_portable_bootstrap/run.mjs"),hepta,"image","cli"],options)
  assert.equal(first.length,327680)
  assert.equal(sha(first),expected)
  let image=first
  for (let i=0;i<4;i++) {
    const path=join(scratch,"g"+i)
    writeFileSync(path,image,{mode:0o500,flag:"wx"})
    assert.equal(sha(readFileSync(path)),expected)
    image=execFileSync(path,[],{...options,input:source,timeout:30000})
    assert.ok(first.equals(image),"generation "+(i+1))
  }
  console.log("HIA-GENERATIONS",abi,release(),reported,4,image.length,sha(image))
}

try {
  if (abi==="linux-arm64") generations()
  if (!(win && arm)) native("flow")
  if (arm) native("typed")
} finally {
  rmSync(scratch,{recursive:true,force:true})
}
