// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Standalone replay for a checkout with the original four final-generation tools.
import {mkdtempSync,readFileSync,writeFileSync,rmSync} from "node:fs"
import {join,resolve} from "node:path"
import {tmpdir} from "node:os"
import {spawnSync} from "node:child_process"
import {createHash} from "node:crypto"
import {extraTools} from "./tools.mjs"

const [seed,folder,fresh,...rest]=process.argv.slice(2)
if (rest.length || !fresh || process.platform!=="linux" || !["arm64","x64"].includes(process.arch))
  throw Error("node replay.mjs BUILDER FINAL_TOOLS EMPTY_DESTINATION (Linux ARM64 or x64 with qemu-user)")
const work=mkdtempSync(join(tmpdir(),"hia-choose-"))
const env={PATH:"/usr/bin:/bin",LC_ALL:"C",TMPDIR:work}
const limits=["--cpu=45","--stack=16777216","--core=0",...(process.arch==="arm64"?
  ["--fsize=0","--as=2147483648","--"]:["--fsize=268435456","--","/usr/bin/qemu-aarch64"])]
function use(key,file,sha) {
  const data=readFileSync(file),out=join(work,key)
  if (createHash("sha256").update(data).digest("hex")!==sha) throw Error(key+" identity")
  writeFileSync(out,data,{flag:"wx",mode:0o500})
  return input=>{
    if (!readFileSync(out).equals(data)) throw Error(key+" readback")
    const p=spawnSync("/usr/bin/prlimit",[...limits,out],{input,cwd:work,env,timeout:60000})
    if (p.status!==0 || p.error || p.signal || p.stderr.length) throw Error(key+" execution")
    return p.stdout
  }
}
try {
  const build=use("builder",seed,"54c6f1dc152e09303f7c5bd792201782e206e0d76acf10020d2979f4d542b47a")
  const tool=(s,h)=>use(s,join(folder,s),h)
  const parse=tool("h201","afca96bab2d53b29d8e272f34425dcd7d0b7a7da9ccd8208fc1ae74bcb72d2a5")
  const render=tool("command","19f184cbc976851e334c823ed6246e936f520d2f868622002031d361801db277")
  const admit=tool("check","862bd621bee66aa3eab5658ecebd9dcb55217436679419cc45def3a37d4df506")
  const result=extraTools(resolve(fresh),build,{parse,render,admit})
  console.log(JSON.stringify(result,null,2))
} finally {
  rmSync(work,{recursive:true,force:true})
}
