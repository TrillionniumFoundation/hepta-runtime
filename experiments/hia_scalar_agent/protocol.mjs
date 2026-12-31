// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {targets} from "../hia_portable_multitarget/assemble.mjs"
import {demo} from "../hia_portable_choice/demo.mjs"

const plain=x=>x!==null && typeof x==="object" && !Array.isArray(x)
const has=(x,k)=>Object.prototype.hasOwnProperty.call(x,k)
const text=maxLength=>({type:"string",maxLength})
const plan=text(4096)
const modes=["textBytes","objectBytes","baseline"]
const fields={source:text(8192),symbol:text(128),
  platforms:{type:"array",items:{type:"string",enum:targets},minItems:1,maxItems:targets.length,uniqueItems:true}}
function tool(name,description,properties) {
  return {name:"hia_scalar_"+name,description,inputSchema:{type:"object",properties,
    required:Object.keys(properties),additionalProperties:false}}
}
const catalog=[
  tool("guide","Read syntax, supported targets and equivalent source forms.",{}),
  tool("assemble","Assemble a pure HIA u32 leaf to the requested ARM64 objects.",fields),
  tool("diagnose","Explain one HIAREG02 plan and return its instruction words.",{plan}),
  tool("select","Check an agent plan against Core and keep originals unless every target improves.",
    {...fields,plan,objective:{type:"string",enum:modes},
     minimumSaving:{type:"integer",minimum:0,maximum:Number.MAX_SAFE_INTEGER}})
]

function valid(v,schema) {
  if (schema.enum && !schema.enum.includes(v)) return false
  if (schema.type==="string") return typeof v==="string" && v.length<=(schema.maxLength ?? Infinity)
  if (schema.type==="array") return Array.isArray(v) && v.length>=schema.minItems &&
    v.length<=schema.maxItems && v.length===new Set(v).size && v.every(x=>valid(x,schema.items))
  if (schema.type==="integer") return Number.isSafeInteger(v) && v>=schema.minimum && v<=schema.maximum
  return false
}

function guide() {
  return {
    targets,source:"One u32 result, one to six u32 arguments, one block, no effects, at most 64 operations.",
    syntax:["v1 uses typed block arguments and JSON attributes for const.",
      "v2 accepts block e(*) and const N. Both use int.{add,sub,mul}.wrap.",
      "HIAREG02 ARITY SYMBOL followed by w0..w9 operations, ret and final LF.",
      "Diagnostics recognize more forms. Only polynomial register operations can pass selection."],
    example:{...demo(),platforms:targets},v1:demo(1).source,
    objective:modes,contract:"One decision for all targets. Save at least one byte per target to select.",
    artifact:"Objects in lowercase hex in platform order. Verify each SHA-256. No linking, execution or deployment.",
    model:"Exact modular polynomial check of the low 32 return bits within the admitted instructions.",
    timing:"Only byte counts. Measure individual devices separately."}
}

function endpoint({select,diagnose},modules=null) {
  const active=modules ? catalog.concat(modules.catalog) : catalog
  const identity=modules ? "hia-scalar-modules" : "hia-scalar"
  const instructions=modules
    ? "Call hia_scalar_guide for leaf functions or hia_module_guide for HIA call graphs. No object will be executed."
    : "Call hia_scalar_guide for syntax and complete arguments. No object will be executed."
  let phase="new"
  const supported=["2025-11-25","2025-06-18","2025-03-26","2024-11-05"]
  function invoke(name,args) {
    if (modules && name.startsWith("hia_module_")) return modules.invoke(name,args)
    if (name==="hia_scalar_guide") return guide()
    if (name==="hia_scalar_diagnose") return diagnose(args.plan)
    const q=name==="hia_scalar_assemble" ? {...args,plan:"",objective:"baseline",minimumSaving:0} : args
    const {receipt,bytes}=select(q)
    const objects=bytes.map((a,i)=>({target:q.platforms[i],hex:
      Array.from(a,b=>b.toString(16).padStart(2,"0")).join("")}))
    return {receipt,objects}
  }
  return line=>{
    let r
    try { r=JSON.parse(line) } catch {
      return {jsonrpc:"2.0",id:null,error:{code:-32700,message:"Parse error"}}
    }
    const notified=plain(r) && !has(r,"id")
    const idOk=plain(r) && (typeof r.id==="string" || Number.isSafeInteger(r.id))
    const id=idOk ? r.id : null
    const error=(code,message)=>({jsonrpc:"2.0",id,error:{code,message}})
    const reply=result=>({jsonrpc:"2.0",id,result})
    if (!plain(r) || r.jsonrpc!=="2.0" || typeof r.method!=="string" || (!notified && !idOk))
      return error(-32600,"Invalid Request")
    if (notified) {
      if (phase==="waiting" && r.method==="notifications/initialized") phase="ready"
      return null
    }
    if (r.method==="ping") return reply({})
    if (r.method==="initialize") {
      const p=r.params
      if (phase!=="new") return error(-32600,"Already initialized")
      if (!plain(p) || typeof p.protocolVersion!=="string" || !plain(p.capabilities) ||
          !plain(p.clientInfo) || typeof p.clientInfo.name!=="string" ||
          typeof p.clientInfo.version!=="string") return error(-32602,"Invalid client")
      phase="waiting"
      return reply({protocolVersion:supported.includes(p.protocolVersion)?p.protocolVersion:supported[0],
        capabilities:{tools:{listChanged:false}},serverInfo:{name:identity,version:"1.0.0"},
        instructions})
    }
    if (phase!=="ready") return error(-32002,"Not initialized")
    if (r.method==="tools/list") return reply({tools:active})
    if (r.method!=="tools/call") return error(-32601,"Method not found")
    const descriptor=active.find(x=>x.name===r.params?.name)
    if (!descriptor) return error(-32602,"Unknown tool")
    const args=has(r.params,"arguments")?r.params.arguments:{}
    const schema=descriptor.inputSchema
    if (!plain(args) || Object.keys(args).length!==schema.required.length ||
        !schema.required.every(k=>has(args,k) && valid(args[k],schema.properties[k])))
      return error(-32602,"Invalid tool arguments")
    try {
      const payload=invoke(descriptor.name,args)
      return reply({content:[{type:"text",text:JSON.stringify(payload)}],isError:false})
    } catch (e) {
      const stage=typeof e.stage==="string" ? e.stage : "verification"
      return reply({content:[{type:"text",text:JSON.stringify({stage,emitted:false})}],isError:true})
    }
  }
}

export {endpoint,guide}
