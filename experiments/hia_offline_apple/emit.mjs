// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync,lstatSync} from "node:fs"
import {join} from "node:path"
import {pathToFileURL} from "node:url"
import {createHash} from "node:crypto"
import assert from "node:assert/strict"
import {offline} from "../hia_offline_targets/route.mjs"
import {inventory} from "../hia_offline_targets/inventory.mjs"
import {provider} from "../hia_offline_targets/rpc.mjs"
import {layout} from "../hia_ios_simulator/mach.mjs"

const digest=data=>createHash("sha256").update(data).digest("hex")
const local=name=>readFileSync(new URL(name,import.meta.url),"utf8")
const arm="arm64-apple-"
const phone=arm+"ios16.0",sim=phone+"-simulator",mac=arm+"macos13"

function inputs(root) {
  const dir="runtime/experiments/hia_"
  const kept=new Map()
  function read(path) {
    let file=root
    for (const item of path.split("/")) {
      file=join(file,item)
      assert.ok(!lstatSync(file).isSymbolicLink())
    }
    const st=lstatSync(file)
    assert.ok(st.isFile() && st.size<=1048576)
    const data=readFileSync(file)
    assert.equal(data.length,st.size)
    if (path.includes("/hia_arm64_flags/") || path.includes("/hia_portable_choice/") ||
        path.endsWith("/assembly_core_frontend.hepta") || path.endsWith("/shift.hepta.inc"))
      kept.set(path,data.toString("utf8"))
    return data
  }
  const records=inventory(read,digest,b=>b.toString("utf8"))
  const modules=path=>import(pathToFileURL(join(root,dir+path)).href)
  return {records,kept,modules,dir}
}

async function variant({kept,dir,modules}) {
  const file=name=>kept.get(dir+name)
  const {apply}=await modules("arm64_flags/flags.mjs")
  const {threeBufferProgram}=await modules("arm64_portable/portable.mjs")
  const original=JSON.parse(file("portable_choice/inputs.json")).shift[0]
  const shift=apply(kept.get("hepta/"+original),file("arm64_flags/shift.patch"),original)
  assert.equal(digest(shift),"a23429fe4607bbe11da018db4e09fc23ef957ba6d1a9485b83c88fe31aa27ef1")
  const src=apply(shift,local("sim.patch"),"flags.hepta.inc")
  assert.equal(digest(src),"cf4acd4b5b3e0959e626d9ab53dea60e027d7f86c0574cb1c707784c82c93538")
  const front=threeBufferProgram(kept.get("hepta/examples/hia_bootstrap/assembly_core_frontend.hepta"))
  const r=front(Buffer.from(src),4194304,90000000,4194304,true)
  assert.equal(r.n,203042)
  const core=digest(r.out.slice(0,r.n))
  assert.equal(core,"2f233e6902077860d0e77e4cc2ecb50a86f831440443ac20f0709e85645ba433")
  const write=threeBufferProgram(src)
  const request=(t,p)=>write(Buffer.from(t+"\n"+p))
  const plans=JSON.parse(file("arm64_flags/plans.json"))
  const bad=[sim+"x",sim.slice(0,-1),sim.replace("16","17"),sim.replace("ios","iOS")]
  for (const target of bad) assert.equal(request(target,plans.late).rejected,true)
  return {request,plans,tool:{source:digest(src),core,rejectedTargets:bad}}
}

async function emit(root) {
  const data=inputs(root)
  const {records,modules}=data
  const {request,plans,tool}=await variant(data)
  const {open}=await modules("flag_agent/open.mjs")
  const {create}=await open(join(root,"hepta"))
  const maker=offline(records,provider({create,digest})),reader=offline(records)
  const descriptors=local("../hia_offline_targets/devices.json")
  assert.equal(digest(descriptors),"d526c9e1897598bc5bdd1ec5fef05ebcc2df6de040cab1c017a174bc12c54833")
  const devices=JSON.parse(descriptors).devices.filter(d=>[mac,phone].includes(d.target))
  assert.deepEqual(devices.map(d=>d.target),[mac,phone])
  const groups={macosx:[],iphoneos:[],iphonesimulator:[]},rows=[]
  for (const f of records.arms.cases) {
    const symbol=f.name,plan=plans[f.key]
    assert.equal(digest(plan),f.plan)
    const forms=[]
    let pair
    for (const spelling of ["v1","v2"]) {
      const query={symbol,spelling,devices,policy:"all-or-none"}
      const batch=JSON.parse(JSON.stringify(maker.prepare(query)))
      const receipt=reader.receive(query,batch)
      assert.equal(receipt.verified,2)
      const [desktop,ios]=batch.packets
      assert.equal(desktop.header,ios.header)
      assert.equal(desktop.manifest.core,f.core)
      assert.equal(ios.manifest.source,desktop.manifest.source)
      if (pair) {
        assert.deepEqual(batch.packets.map(p=>p.hex),pair.map(p=>p.hex))
        assert.notEqual(ios.manifest.source,pair[1].manifest.source)
      }
      pair=batch.packets
      forms.push({spelling,source:ios.manifest.source,manifests:receipt.manifests})
    }
    const [desktop,ios]=pair.map(p=>Buffer.from(p.hex,"hex"))
    const body=Buffer.alloc(4*f.words.length)
    f.words.forEach((w,i)=>body.writeUInt32LE(Number(w),4*i))
    const check=t=>{
      const response=request(t,plan)
      assert.equal(response.rejected,false)
      return Buffer.from(response.bytes)
    }
    // The new writer must retain every original target, even outside Apple.
    for (const rec of f.objects)
      assert.equal(digest(check(rec.target)),rec.sha256)
    const simulator=check(sim)
    assert.equal(simulator.length,ios.length)
    assert.equal(simulator[192],7)
    assert.equal(ios[192],2)
    assert.ok(simulator.every((v,i)=>i===192 || v===ios[i]))
    layout(ios,1,2).locate(symbol,body)
    layout(simulator,1,7).locate(symbol,body)
    assert.throws(()=>layout(ios,1,7))
    assert.throws(()=>layout(simulator,1,2))
    for (const [sdk,bytes] of Object.entries({macosx:desktop,iphoneos:ios,iphonesimulator:simulator})) {
      assert.deepEqual(bytes.subarray(320,320+body.length),body)
      groups[sdk].push({symbol,bytes,body,header:pair[0].header})
    }
    rows.push({symbol,forms,core:f.core,plan:f.plan,body:digest(body),
      macos:digest(desktop),ios:digest(ios),simulator:digest(simulator)})
  }
  const report={schema:"hia.offline.apple.objects.v1",package:records.packageID,tool,
    inputs:rows,offlinePackets:20,retainedObjects:25,simulatorObjects:5,executed:false}
  return {groups,report}
}
export {emit,digest,local}
