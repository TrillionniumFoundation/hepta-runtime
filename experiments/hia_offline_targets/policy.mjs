// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Apple floors come from LC_BUILD_VERSION. API 35 is an explicit build
// profile of this experiment. It cannot be inferred from an ELF header.
const profiles=[
  ["aarch64-unknown-linux-gnu","linux","arm64","aapcs64-gnu","ELF","native","gnu-link",null],
  ["aarch64-linux-android","android","arm64","arm64-v8a","ELF","device","ndk-api35-link",35],
  ["arm64-apple-macos13","macos","arm64","darwin-arm64","Mach-O","native","macos-sdk-link",13],
  ["arm64-apple-ios16.0","ios","arm64","darwin-arm64","Mach-O","device","iphoneos-sdk-link",16],
  ["aarch64-pc-windows-msvc","windows","arm64","msvc-arm64","COFF","native","msvc-link",null],
  ["x86_64-unknown-linux-gnu","linux","x86_64","sysv-gnu","ELF","native","gnu-link",null],
  ["x86_64-pc-windows-msvc","windows","x86_64","msvc-x64","COFF","native","msvc-link",null]
].map(([target,os,arch,abi,format,environment,pipeline,minRelease])=>
  Object.freeze({target,os,arch,abi,format,environment,pipeline,minRelease}))

const fields=["id","target","os","arch","abi","format","environment","pipeline",
              "release","intent","maxObjectBytes"]
const idPattern=/^[A-Za-z][A-Za-z0-9_-]{0,31}$/
function need(ok,code) { if (!ok) throw Error(code) }
function shape(value,keys,code) {
  need(value && typeof value==="object" && !Array.isArray(value) &&
       Object.keys(value).length===keys.length && keys.every(k=>Object.hasOwn(value,k)),code)
}
function describe(d) {
  shape(d,fields,"descriptor")
  need(typeof d.id==="string" && idPattern.test(d.id),"device_id")
  for (const k of fields.slice(1,8).concat("intent"))
    need(typeof d[k]==="string" && d[k].length>0 && d[k].length<=64 && /^[A-Za-z0-9_.-]+$/.test(d[k]),"descriptor")
  need(d.release===null || (Number.isSafeInteger(d.release) && d.release>=1 && d.release<=65535),"release")
  need(Number.isSafeInteger(d.maxObjectBytes) && d.maxObjectBytes>=0 &&
       d.maxObjectBytes<=1048576,"quota")
  return Object.fromEntries(fields.map(k=>[k,d[k]]))
}
function match(d) {
  const p=profiles.find(x=>x.target===d.target)
  if (!p) return "unknown_target"
  for (const k of ["os","arch","abi","format","environment","pipeline"])
    if (d[k]!==p[k]) return k+"_mismatch"
  if (d.intent!=="relocatable-object") return "requires_unverified_support"
  if (p.minRelease===null) {
    if (d.release!==null) return "release_not_modeled"
  } else if (d.release===null || d.release<p.minRelease) return "release_too_old"
  return null
}
function request(raw) {
  shape(raw,["symbol","spelling","policy","devices"],"request")
  need(["all-or-none","eligible-only"].includes(raw.policy),"policy")
  need(["v1","v2"].includes(raw.spelling),"spelling")
  need(Array.isArray(raw.devices) && raw.devices.length>0 && raw.devices.length<=32,"devices")
  const devices=raw.devices.map(describe)
  need(new Set(devices.map(x=>x.id)).size===devices.length,"duplicate_device")
  return {...raw,devices}
}

export {profiles,shape,describe,match,request,need}
