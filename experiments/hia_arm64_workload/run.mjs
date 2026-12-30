// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync} from "node:fs"
import {resolve} from "node:path"
import {createHash} from "node:crypto"
import {checkFrontend} from "./frontend.mjs"
import {inputs} from "../hia_arm64_portable/files.mjs"
import {threeBufferProgram,portableTools} from "../hia_arm64_portable/portable.mjs"
import {pairedWire} from "../hia_arm64_portable/timings.mjs"
import {policy,solve,pack} from "./policy.mjs"
import {verify} from "./verify.mjs"

const [, ,root,action="test"] = process.argv
if (!root || !["describe","advise","test"].includes(action))
  throw new Error("usage: node run.mjs HEPTA [test|describe|advise]")
const local = file => readFileSync(new URL(file,import.meta.url),"utf8")
const data = inputs(root)
const tools = portableTools(data.diagnose,data.trial)
const run = threeBufferProgram(local("./select.hepta.inc"))
const agent = policy(data,tools,pairedWire,run)
let result
if (action === "describe") result = agent.describe()
if (action === "advise") result = agent.advise(JSON.parse(readFileSync(0,"utf8")))
if (action === "test") {
  const original = readFileSync(resolve(root,"examples/hia_bootstrap/assembly_core_frontend.hepta"))
  if (createHash("sha256").update(original).digest("hex") !== "645052056e0678a871a88e35fe2423c7ab06530bb4a30e95668e7445fd08fc2e")
    throw new Error("frontend source mismatch")
  const frontend = checkFrontend(threeBufferProgram,original.toString("utf8"),local("./select.hepta.inc"))
  result = {frontend,...verify(agent,run,solve,pack)}
  if (JSON.stringify(result) !== JSON.stringify(JSON.parse(local("./results.json"))))
    throw new Error("workload replay mismatch")
}
console.log(JSON.stringify(result,null,2))
