// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Standalone reader. Only the explicit optional Hepta inventory path is configurable.
import {readFileSync} from "node:fs"
import {createHash} from "node:crypto"
import {preflight, verifyPrior} from "./preflight.mjs"
import {checks} from "./checks.mjs"

const local = path => readFileSync(new URL(path, import.meta.url), "utf8")
const sha256 = value => createHash("sha256").update(value).digest("hex")
const args = process.argv.slice(2)
if (args.length && (args.length !== 2 || args[0] !== "--prior"))
  throw new Error("Usage: node check.mjs [--prior remaining.jsonl]")
if (args.length) verifyPrior(readFileSync(args[1],"utf8"),sha256)
const controls = checks(sha256)
const {records, ...report} = preflight(path => local("../../"+path),sha256)
const receipts = records.map(row => JSON.stringify(row)+"\n").join("")
report.receiptsSHA256 = sha256(receipts)
if (receipts !== local("./receipts.jsonl") ||
    JSON.stringify(report,null,2)+"\n" !== local("./summary.json"))
  throw new Error("Preflight differs from recorded observations")
console.log(JSON.stringify({status:"verified", controls, priorChecked:!!args.length,
                            ...report},null,2))
