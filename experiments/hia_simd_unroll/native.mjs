// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {createHash} from "node:crypto"
import {readFileSync,writeFileSync,chmodSync,mkdtempSync,rmSync} from "node:fs"
import {tmpdir} from "node:os"
import {spawnSync} from "node:child_process"
import {join,resolve} from "node:path"
import {threeBufferProgram} from "../hia_arm64_portable/portable.mjs"
import {ascii,context} from "../hia_portable_platform/build.mjs"
import {need,assemble} from "../hia_portable_platform/elf.mjs"
import {produce} from "./produce.mjs"

const [root,mode,...extra]=process.argv.slice(2)
need(root && !extra.length && ["check","run"].includes(mode),"node native.mjs HEPTA_ROOT check|run")
const read=s=>readFileSync(new URL(s,import.meta.url),"utf8")
const digest=b=>createHash("sha256").update(b).digest("hex")
const base=s=>read("../hia_arm64_neon/"+s)
const suite=produce(base("vector.hepta.inc"),base("plans.json"),base("bindings.json"),digest)
const pins=read("../hia_portable_platform/inputs.json")
need(digest(pins)==="3a57143cb47b50442187a972d8fab3cb80c72059702c46c49dcc73b0e5e40ea2","platform")
const data={}
for (const [key,[file,,size,hash]] of Object.entries(JSON.parse(pins).inputs)) {
  const bytes=readFileSync(resolve(root,file))
  need(bytes.length===size && digest(bytes)===hash,"compiler source")
  data[key]=bytes.toString("utf8")
}
const ctx=context(data,threeBufferProgram,digest)
const input=ascii(suite.assembly)
const {image}=assemble(ctx.compiler,input,digest)
const result=ctx.writer(input,4194304,100000000,image.length,true,undefined,image)
const report={source:digest(input),source_bytes:input.length,image:digest(image),image_bytes:image.length,
  object:digest(result.out.subarray(0,result.n)),object_bytes:result.n}
const frozen={"source":"5706b4eb32cfce3766700c8e5ca173d700ff0087e5259248aedca9a5e6c4334b","source_bytes":61818,"image":"b18c90537ff7c0d86e09da4546bf61d2110640f4cdcfce775227b82d0d672e87","image_bytes":65536,"object":"ed4b038a88dae6256940ef7f5bc9927ddf6357f49e68c693f0ec80837dc26c1e","object_bytes":47320}
need(JSON.stringify(report)===JSON.stringify(frozen),"self-assembled encoder")
if (mode==="run") {
  need(process.platform==="linux" && process.arch==="arm64","Linux ARM64")
  const dir=mkdtempSync(join(resolve(tmpdir()),"hia-unroll-"))
  const tool=join(dir,"emit")
  try {
    chmodSync(dir,0o700)
    writeFileSync(tool,image,{mode:0o500,flag:"wx"})
    chmodSync(tool,0o500)
    function run(input,expected) {
      need(digest(readFileSync(tool))===frozen.image,"pinned encoder")
      const p=spawnSync("/usr/bin/prlimit",["--cpu=20","--as=2147483648","--stack=8388608",
        "--fsize=0","--core=0","--",tool],{input,cwd:dir,env:{PATH:"/usr/bin:/bin",LC_ALL:"C"},
        timeout:12000,maxBuffer:4096,killSignal:"SIGKILL"})
      need(!p.error && !p.signal && p.stderr.length===0 &&
        (expected?p.status===0 && p.stdout.equals(expected):p.status===75 && !p.stdout.length),"emitter output")
    }
    for (const {input,obj} of suite.generated) {
      run(input,obj)
      const wrong=input.slice()
      wrong[12]=51
      run(wrong,null)
    }
    report.accepted=suite.generated.length
    report.refused=suite.generated.length
  } finally {
    rmSync(dir,{recursive:true,force:true})
  }
}
process.stdout.write(JSON.stringify(report,null,2)+"\n")
