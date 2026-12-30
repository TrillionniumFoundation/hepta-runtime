// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {readFileSync} from "node:fs"
import {createHash} from "node:crypto"
import {analyze} from "./cases.mjs"

const local = path => readFileSync(new URL(path,import.meta.url),"utf8")
const read = path => local("../../"+path)
const sha = value => createHash("sha256").update(value).digest("hex")
const result = analyze(read,sha)
if (JSON.stringify(result,null,2)+"\n" !== local("./result.json"))
  throw new Error("unexpected evidence")
const {records,...report} = result
console.log(JSON.stringify(report,null,2))
