// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {framer} from "./frames.mjs"

// Exercise the same parser as the stdio entry with a fresh endpoint per schedule.
function frameTest(create,decode) {
  const need=ok=>{if (!ok) throw new Error("frame transcript")}
  const bytes=s=>Uint8Array.from(s,x=>x.charCodeAt(0))
  const json=(id,method,params={})=>JSON.stringify({jsonrpc:"2.0",id,method,params})
  const hello=json(1,"initialize",{clientInfo:{name:"test",version:"1"},capabilities:{},protocolVersion:"2025-11-25"})
  const ping=json(2,"ping")
  const transcript=bytes([hello+"\r",json(undefined,"notifications/initialized"),ping,
    json(3,"tools/list"),json(4,"tools/call",{name:"hia_scalar_guide",arguments:{}}),
    ping.padEnd(65536," "),ping.padEnd(65537," "),"\xff","{",json(5,"ping"),
    json(6,"ping")].join("\n"))
  let expected
  const chunks=[1,7,63,4096,65536,transcript.length]
  for (const n of chunks) {
    const feed=framer(create(),decode), replies=[]
    for (let i=0;i<transcript.length;i+=n)
      replies.push(...feed(transcript.subarray(i,i+n)))
    need(replies.length===9 && replies.every(s=>s.endsWith("\n") && !s.slice(0,-1).includes("\n")))
    const r=replies.map(s=>JSON.parse(s))
    need(r[0].result.protocolVersion==="2025-11-25" && r[1].id===2)
    need(r[2].result.tools.length===4 && !r[3].result.isError)
    need(r[4].id===2 && r[5].error.code===-32600 && r[6].error.code===-32700)
    need(r[7].error.code===-32700 && r[8].id===5)
    const wire=replies.join("")
    if (!expected) expected=wire
    need(expected===wire)
  }
  return {chunks,bytes:transcript.length,replies:9,unfinished:1}
}
export {frameTest}
