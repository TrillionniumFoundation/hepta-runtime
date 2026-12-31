// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Disposable Linux CI runner only. No pre-existing AVD, SDK daemon or serial.
import assert from "node:assert/strict"
import {spawn,spawnSync} from "node:child_process"
import {createHash,randomInt,randomUUID} from "node:crypto"
import {closeSync,mkdirSync,openSync,readFileSync,readSync,statfsSync} from "node:fs"
import {join} from "node:path"
import {createServer} from "node:net"
import {setTimeout as sleep} from "node:timers/promises"

const image="system-images;android-35;default;x86_64"

function revision(dir) {
  const text=readFileSync(join(dir,"source.properties"),"utf8")
  const match=/^Pkg\.Revision\s*=\s*(\S+)/m.exec(text)
  assert.ok(match,"SDK revision")
  return match[1]
}
function hashImage(path) {
  const fd=openSync(path,"r"), sum=createHash("sha256"), buf=Buffer.alloc(4194304)
  try {
    let n
    while ((n=readSync(fd,buf,0,buf.length,null))) sum.update(buf.subarray(0,n))
    return sum.digest("hex")
  } finally { closeSync(fd) }
}

// Reserve loopback ports, never search existing endpoints or talk to an
// already bound emulator. Release immediately before spawning our own tools.
function reserve(port) {
  return new Promise((resolve,reject)=>{
    const server=createServer(socket=>socket.destroy())
    server.once("error",reject)
    server.listen({host:"127.0.0.1",port,exclusive:true},()=>resolve(server))
  })
}
async function ports() {
  const consolePort=5554+2*randomInt(16)
  const owned=[]
  try {
    for (const p of [consolePort,consolePort+1,0]) owned.push(await reserve(p))
    return {consolePort,serverPort:owned[2].address().port}
  } finally {
    await Promise.all(owned.map(s=>new Promise(resolve=>s.close(resolve))))
  }
}

async function simulate(sdk,work,binary,expected,digest) {
  assert.notEqual(process.getuid(),0,"unprivileged runner required")
  const home=join(work,"home"), avds=join(home,".android/avd")
  mkdirSync(avds,{recursive:true,mode:0o700})
  const adb=join(sdk,"platform-tools/adb")
  const emulator=join(sdk,"emulator/emulator")
  const manager=join(sdk,"cmdline-tools/latest/bin/avdmanager")
  const system=join(sdk,...image.split(";"))
  const packages={image,revision:revision(system),platform_tools:revision(join(sdk,"platform-tools")),
    emulator:revision(join(sdk,"emulator")),system_sha256:hashImage(join(system,"system.img"))}
  const name="HIA_"+randomUUID().replaceAll("-","")
  const env={HOME:home,TMPDIR:work,PATH:process.env.PATH,LANG:"C.UTF-8",
    ANDROID_HOME:sdk,ANDROID_SDK_ROOT:sdk,ANDROID_AVD_HOME:avds,
    JAVA_TOOL_OPTIONS:'-Duser.home="'+home+'" -Djava.io.tmpdir="'+work+'"',
    ANDROID_USER_HOME:join(home,".android"),ANDROID_EMULATOR_HOME:join(home,".android"),
    ADB_LOCAL_TRANSPORT_MAX_PORT:"0",ADB_MDNS_AUTO_CONNECT:"0"}
  if (process.env.JAVA_HOME) env.JAVA_HOME=process.env.JAVA_HOME
  const options={env,cwd:work}
  const run=(program,args,timeout=30000,input)=>{
    const r=spawnSync(program,args,{...options,encoding:"utf8",timeout,input,maxBuffer:2**20})
    if (r.error) throw r.error
    assert.equal(r.status,0,r.stderr || "SDK command failed")
    return r.stdout.trim()
  }
  run(manager,["create","avd","-n",name,"-k",image,"-p",join(avds,name+".avd")],120000,"no\n")
  const accel=spawnSync(emulator,["-accel-check"],{...options,timeout:30000}).status===0?"on":"off"
  // Emulator 37 asks users to opt in to its TCG backend when KVM is
  // unavailable. This only affects this process and its disposable AVD.
  if (accel==="off") env.ANDROID_I_WANT_MY_TCG="yes"
  const {consolePort,serverPort}=await ports()
  assert.notEqual(serverPort,5037)
  const serial="emulator-"+consolePort
  env.ANDROID_ADB_SERVER_PORT=String(serverPort)
  env.ANDROID_SERIAL=serial
  const disk=statfsSync(work)
  console.error("HIA Android image",JSON.stringify({...packages,accel,
    availableMiB:Math.floor(disk.bavail*disk.bsize/1048576)}))
  const help=spawnSync(emulator,["-help-all"],{...options,encoding:"utf8",timeout:20000,maxBuffer:2**20})
  const metricOption=/\s-no-metrics\b/.test((help.stdout||"")+(help.stderr||""))?["-no-metrics"]:[]
  const owned=[]
  function start(program,args) {
    const child=spawn(program,args,{...options,stdio:["ignore","pipe","pipe"]})
    child.label=program===adb?"adb":"emulator"
    child.diagnostics=new Set()
    child.messages=[]
    const collect=chunk=>{
      const line=chunk.toString().toLowerCase()
      if (child.label==="emulator") for (const row of line.split(/[\r\n]+/)) {
        if (!/\b(error|fatal|panic|unsupported|not supported|no space|not enough|requires hardware)\b/.test(row)) continue
        if (/token|password|key=|authorization|cookie/i.test(row)) continue
        const message=row.replace(/[^ -~]/g,"").replace(/\/[^ ]+/g,"<path>").slice(0,200)
        if (child.messages.length<8) child.messages.push(message)
      }
      for (const key of ["unknown option","unknown avd","invalid option","unknown parameter",
        "invalid command","invalid port","cannot find","not found","no such file",
        "insufficient","disk space","not enough","insufficient disk","not enough space","unknown gpu","requires kvm","is not supported","invalid avd","no accelerator","not installed","failed to create","failed to start","is too small","missing kernel","cannot run","gpu mode","swiftshader",
        "vulkan","kvm","requires hardware","acceleration","unsupported","not supported",
        "failed to initialize","already running","permission denied","could not launch",
        "cannot open","could not open","exceeds","too long","failed to bind",
        "broken avd","panic","fatal","error"]) {
        if (line.includes(key)) child.diagnostics.add(key)
      }
    }
    child.stdout.on("data",collect)
    child.stderr.on("data",collect)
    child.once("error",e=>{child.failure=e})
    owned.push(child)
  }
  function checkChildren() {
    for (const child of owned) {
      if (child.failure) throw child.failure
      assert.ok(child.pid && child.exitCode===null && child.signalCode===null,JSON.stringify({
        process:child.label,exit:child.exitCode,signal:child.signalCode,diagnostics:[...child.diagnostics],messages:child.messages}))
    }
  }
  const device=(args,timeout)=>{
    checkChildren()
    return run(adb,["-P",String(serverPort),"-s",serial,...args],timeout)
  }
  const property=key=>device(["shell","getprop",key])
  try {
    start(adb,["-P",String(serverPort),"--one-device",serial,"server","nodaemon"])
    await sleep(1500)
    checkChildren()
    start(emulator,["-avd",name,"-port",String(consolePort),"-no-window","-no-audio",
      "-no-boot-anim","-no-snapshot",...metricOption,"-gpu","software","-feature","-Vulkan",
      "-partition-size","2048","-camera-front","none","-camera-back","none","-memory","2048","-accel",accel])
    await sleep(4000)
    device(["wait-for-device"],accel==="on"?360000:600000)
    assert.equal(device(["emu","avd","name"]).split(/\r?\n/)[0],name,"new AVD only")
    const deadline=Date.now()+(accel==="on"?600000:1200000)
    while (property("sys.boot_completed")!=="1") {
      if (Date.now()>deadline) throw Error("Android boot timeout")
      await sleep(4000)
    }
    const abi=property("ro.product.cpu.abi"), api=Number(property("ro.build.version.sdk"))
    assert.equal(abi,"x86_64")
    assert.equal(api,35)
    assert.ok(property("ro.kernel.qemu")==="1" || property("ro.boot.qemu")==="1","emulator required")
    const build=property("ro.build.fingerprint")
    const pageBytes=Number(device(["shell","getconf","PAGE_SIZE"]))
    assert.ok([4096,16384].includes(pageBytes))
    assert.equal(digest(readFileSync(binary)),expected)
    // Only this linked and checked file goes into the new emulator. Neither
    // root nor a permission change is requested. Read it back before calling.
    const path="/data/local/tmp/"+name
    device(["push",binary,path])
    const copy=join(work,"returned")
    device(["pull",path,copy])
    assert.equal(digest(readFileSync(copy)),expected,"guest bytes")
    const reply=device(["shell",path],120000)
    assert.equal(reply,"cases=65536 calls=327680 checksum=c6a18805")
    return {packages,abi,api,build,pageBytes,acceleration:accel,
      executable_sha256:expected,readback:true,calls:327680,reply}
  } finally {
    // Only child processes started above. Never kill a shared ADB server.
    for (const child of owned.reverse()) {
      if (!child.pid || child.exitCode!==null || child.signalCode!==null) continue
      const done=new Promise(resolve=>child.once("close",resolve))
      child.kill("SIGTERM")
      const timer=setTimeout(()=>child.kill("SIGKILL"),15000)
      try { await done } finally { clearTimeout(timer) }
    }
  }
}
export {simulate}
