// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {execFileSync,spawnSync} from "node:child_process"
import {chmodSync,mkdtempSync,readFileSync,rmSync,writeFileSync} from "node:fs"
import {tmpdir} from "node:os"
import {join,resolve} from "node:path"
import {fileURLToPath} from "node:url"
import {digest,local,pinned,inputs,prepare} from "./prepare.mjs"
import {need,equal} from "../hia_portable_platform/elf.mjs"
import {ascii} from "../hia_portable_platform/build.mjs"
import {threeBufferProgram} from "../hia_arm64_portable/portable.mjs"
import {tools,checkPlans,tests} from "../hia_arm64_flags/flags.mjs"

import {standalone,retained,sameCommand,seedHash} from "./standalone.mjs"

const [root,seed,option,...extra] = process.argv.slice(2)
const bootstrap=option==="--bootstrap"
need(root && seed && !extra.length && (option===undefined || (bootstrap && !seed.startsWith("--"))),
     "node run.mjs HEPTA_ROOT --prepare | --standalone | PLATFORM_SEED [--bootstrap]")
const h = resolve(root)
const setup = inputs(h)
const {modules,report} = prepare(setup)
const target = "aarch64-unknown-linux-gnu\n"

function replay(dir,boot,stamps) {
  const {src,patches,paths,ctx,sources} = setup
  const options = {cwd:dir,timeout:30000,killSignal:"SIGKILL",maxBuffer:4194304,
                   env:{PATH:"/usr/bin:/bin",LC_ALL:"C"}}
  const put = (name,bytes)=>writeFileSync(join(dir,name),bytes,{flag:"wx",mode:0o600})
  const get = name=>readFileSync(join(dir,name))
  let launches = 0
  function install(name,bytes,stamp) {
    need(digest(bytes)===stamp,"image "+name)
    put(name,bytes)
    chmodSync(join(dir,name),0o500)
    return (raw,expectedStatus=0)=>{
      need(digest(get(name))===stamp,"reread "+name)
      need(raw.length>0 && raw.length<=4194304,"request bound")
      const r=spawnSync("/usr/bin/prlimit",["--cpu=20","--as=2147483648","--stack=16777216",
        "--core=0","--fsize=0","--",join(dir,name)],{...options,input:raw})
      launches++
      need(!r.error && !r.signal && r.status===expectedStatus && r.stderr.length===0 &&
           (!expectedStatus || !r.stdout.length),"launch "+launches+" "+name+
           " status "+r.status+" "+(r.error?.code||r.signal||""))
      return r.stdout
    }
  }

  // Rebuild the platform and standalone HIA commands from their actual streams.
  const id = "7dc84ddb59c9c7461956937b71e79f6bffb9fe70d35cadc9da452d49a1af2584"
  const p0 = install("platform0",readFileSync(resolve(seed)),id)
  const rebuilt = p0(ascii(ctx.inputs.join("")))
  const platform = install("platform1",rebuilt,id)
  let assembler = install("a0",boot.image,seedHash)
  for (let i=1;i<=3;i++) {
    const image = assembler(boot.raw)
    need(equal(image,boot.image),"fixed point "+i)
    assembler=install("a"+i,image,seedHash)
  }
  const native = {}
  for (const [name,m] of Object.entries(modules)) {
    const obj = platform(ascii(target+sources[name]))
    need(equal(obj,m.obj),"platform object "+name)
    const direct = assembler(m.src)
    sameCommand(m.image,direct)
    need(stamps.commands[name].prior===report[name].sha256,"archive "+name)
    need(equal(obj.subarray(64,64+report[name].body_bytes),
               direct.subarray(8192,8192+report[name].body_bytes)),"body "+name)
    if (name==="admit") {
      put("admit.o",obj)
      put("admit.hia",m.src)
    }
    native[name] = install(name,direct,stamps.commands[name].sha256)
  }
  console.log("HIA-REBUILD",id,seedHash,Object.keys(native))

  // The dedicated CLI supplies exactly 1 MiB. Bind the 8 MiB verifier by its
  // HIA f0 signature and compare the complete derived ELF before linking.
  const here = name=>fileURLToPath(new URL(name,import.meta.url))
  const inc = join(h,"experiments/hia_arm64_entry_binding")
  const stack = Number(execFileSync("/usr/bin/python3",["-IB",here("proposal.py"),h],options))
  need(Number.isInteger(stack) && stack>0 && stack<=8388608,"envelope")
  const obj = native.binder(get("request"))
  need(equal(obj,get("expected.o")),"bound object")
  put("bound.o",obj)
  need(digest(local("host.c"))==="f821cb26ec43eb7416950799aedf54741688e4b908fc6dd975ab0a5b88c7cc7e" &&
       digest(readFileSync(join(inc,"hia_f0.h")))==="ed99707f5383dc164465a38b0dc275655fbd291f869c9b3642e314627db77d75","host")
  execFileSync("/usr/bin/cc",["-std=c11","-O2","-I",inc,here("host.c"),"bound.o",
    "-Wl,-z,noexecstack","-o","check"],options)
  const app = get("check")
  const check = install("admission",app,digest(app))
  for (const [key,stamp] of Object.entries({
    diagnose:"e5cb26513f450531858a2c8a46e0e012c1aa3b29734ee88d42ae20a74231cdb1",
    shift:"b9e8a873afb4060910b597c7ecdb8f1308dc1a74bbc4d65aa13728a6e53f029b"
  })) {
    const core = native.frontend(modules[key].src)
    need(digest(core)===stamp,"Core "+key)
    const admitted = check(core)
    need(admitted.length===4 && admitted.readUInt32LE()===0,"admission "+key)
    const bad = Buffer.from(core)
    bad[0]=0
    const refused = check(bad)
    need(refused.length===4 && refused.readUInt32LE()!==0,"control "+key)
    console.log("HIA-ADMISSION",key,core.length,stamp,stack,refused.readUInt32LE())
  }

  const reference=tools(src,patches,paths,digest)
  const original=pinned("../hia_flow_plans/bindings.json",
    "5784d282b7b91eb47bfa97a5d06a5a2d301f231bb3fd2e633c5710ef7dc22b76")
  const plans=pinned("../hia_arm64_flags/plans.json",
    "7ed5519422c9fec1e611bfc0d3c57775b95ed19c165fab1251e5be074446f143")
  const diag=threeBufferProgram(sources.diagnose)
  let diagnostics=0,objects=0,refusals=0
  const backend={
    explain(plan) {
      const raw=ascii(plan)
      const expected=diag(raw)
      const observed=native.diagnose(raw)
      need(!expected.rejected && equal(observed,expected.bytes),"native diagnosis "+diagnostics)
      diagnostics++
      return reference.explain(plan)
    },
    assemble(label,plan) {
      const expected=reference.assemble(label,plan)
      const bytes=native.shift(ascii(label+"\n"+plan),expected.rejected?75:0)
      need(equal(bytes,expected.bytes),"native assembler "+label)
      if (expected.rejected) refusals++
      else objects++
      return {bytes,rejected:expected.rejected}
    }
  }
  const {cases}=checkPlans(backend,original,plans,digest)
  need(digest(JSON.stringify({cases},null,2)+"\n")===
    "3720648274fd8e121a46165c3dd6ba520fb97b08c1847b1570e37e3abdecbaf2","native binding")
  const controls=tests(backend)
  need(controls.positive===116 && controls.negative===44 &&
       diagnostics===165 && objects===141 && refusals===44,"coverage")
  console.log("HIA-FLAGS-NATIVE",JSON.stringify({launches,diagnostics,objects,refusals,controls}))
  if (bootstrap) {
    const vector = ascii(local("../hia_arm64_neon/vector.hepta.inc"))
    need(digest(vector)==="34a9b711cd9ec175216fb354a3f48a11643878d2ecac39c4d3536d9f19d25f2a","NEON assembler")
    const vectorCore=native.frontend(vector)
    need(digest(vectorCore)==="3c6fc882ade28d83f092d1b12d94f6bb50cd08bcd5e6ef12545aba7df95c64eb","NEON Core")
    const approved=check(vectorCore)
    console.log("HIA-NEON-CORE",vectorCore.length,digest(vectorCore),approved.toString("hex"))
    need(approved.length===4 && approved.readUInt32LE()===0,"NEON admission")
    const image=assembler(vector)
    const neon=install("neon",image,"0eafb5dcb2ab55dbfeeb75400a4ac20fc77dbc1edf185118fcf06c9738e7b787")
    const bindings=pinned("../hia_arm64_neon/bindings.json","694f781c5795da683f7715aa6395e0be438ec54181deb289a9fad43a9f8d8f30")
    const vectors=JSON.parse(local("../hia_arm64_neon/plans.json"))
    for (const item of bindings.cases) {
      const plan=ascii(vectors[item.name.slice(10)])
      need(digest(plan)===item.plan,"plan "+item.name)
      const obj=neon(plan)
      need(digest(obj)===item.objects[0].sha256,"vector ELF "+item.name)
      const changed=plan.slice()
      changed[0]=0
      neon(changed,75)
    }
    need(bindings.cases.length===5,"NEON cases")
    console.log("HIA-NEON-NATIVE",digest(image),bindings.cases.length)
    const path=here("../hia_call_bootstrap/run.mjs")
    const out=execFileSync(process.execPath,[path,h,"native",join(dir,"a0"),
      join(dir,"admission"),digest(app)],{cwd:dir,env:{...options.env,TMPDIR:dir},
      timeout:1800000,maxBuffer:4194304,stdio:["ignore","pipe","inherit"]})
    const proof=JSON.parse(out.toString("utf8"))
    need(proof.comparisons===42 && proof.objectEmissions===84 && proof.rejections===161 &&
      proof.applicationRuns===0 && proof.generations.length===4 &&
      proof.generations.every(s=>s===seedHash),"call bootstrap")
    console.log("HIA-CALL-BOOTSTRAP",JSON.stringify(proof))
  }
}

if (seed==="--prepare") process.stdout.write(JSON.stringify(report,null,2)+"\n")
else {
  const boot=standalone(setup.ctx.inputs[7],digest)
  const stamps=pinned("standalone.json","7d5460db5631dcf029a3ce108df0bd181740749882d7274a91b6c49542bccdb8")
  need(JSON.stringify(boot.record)===JSON.stringify(stamps.seed),"standalone seed receipt")
  if (seed==="--standalone") {
    const raw=JSON.stringify(retained(boot,modules,digest),null,2)+"\n"
    need(raw===local("standalone.json"),"standalone receipts")
    process.stdout.write(raw)
  } else {
    need(process.platform==="linux" && process.arch==="arm64","Linux ARM64 only")
    const dir=mkdtempSync(join(resolve(tmpdir()),"hia-flags-"))
    try {
      chmodSync(dir,0o700)
      replay(dir,boot,stamps)
    } finally {
      rmSync(dir,{recursive:true,force:true})
    }
  }
}
