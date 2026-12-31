// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {once} from "node:events"
import {open} from "./open.mjs"

const [root,mode="stdio",...extra]=process.argv.slice(2)
if (!root || extra.length || !["test","stdio"].includes(mode))
  throw Error("node server.mjs HEPTA_ROOT [stdio|test]")
const {create}=await open(root)
if (mode==="test") {
  const {exercise}=await import("./session.mjs")
  const reply=create()
  const report=await exercise(async raw=>reply(raw))
  process.stdout.write(JSON.stringify(report,null,2)+"\n")
} else {
  const {framer}=await import("../hia_scalar_agent/frames.mjs")
  const decoder=new TextDecoder("utf-8",{fatal:true})
  const consume=framer(create(),bytes=>decoder.decode(bytes))
  for await (const data of process.stdin)
    for (const line of consume(data))
      if (!process.stdout.write(line)) await once(process.stdout,"drain")
}
