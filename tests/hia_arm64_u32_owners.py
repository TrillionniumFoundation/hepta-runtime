#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Inspect only completed macOS u32 originals, then verify their exact restart replay."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import sys


ORIGINAL = "f32d72e3661e7c7ae0a47c8cdd6eaae8341ebfde7a5924d9b30e0bec846583e6"


def require(ok):
    if not ok:
        raise ValueError("unverified original u32 scene or owner")


def digest(data):
    return sha256(data).hexdigest()


def capture(path, pin):
    require(path.is_absolute() and path.resolve(strict=True) == path and path.is_file()
            and path.stat().st_nlink == 1 and 0 < path.stat().st_size <= 100 << 20)
    raw = path.read_bytes()
    require(digest(raw) == pin)
    return raw


def lifecycle():
    here = Path(__file__).resolve()
    origin = here.with_name("hia_arm64_u32_pair.py")
    capture(origin, ORIGINAL)
    driver = runpy.run_path(str(origin))
    body, stdio = driver["driver"]()
    arm = dict(__name__="scene", __file__=str(origin), stdio=stdio)
    exec(body, arm)
    source = here.with_name("hia_cross_host_lifecycle.py")
    body = capture(source, driver["GATE"]).decode()
    line = '    argv.append("--request-json-stdin")'
    require(body.count(line) == 1)
    body = body.replace(line, "    argv.extend(arm_args(worker))\n" + line)
    gate = dict(__name__="owner_read", __file__=str(here), arm_args=arm["arguments"],
                tracked=stdio["tracked"], finish=stdio["finish"])
    exec(compile(stdio["modify"](body), str(source), "exec"), gate)
    return gate, arm


def completed(args, gate, arm):
    root = args.output
    require(root.resolve(strict=True) == root and not (root / "resume-after-scene").exists()
            and not (root / "resume-publication").exists())
    report = json.loads(capture(root / "report.json", args.report_sha256))
    lines = capture(root / "journal.jsonl", args.journal_sha256).splitlines()
    rows = [json.loads(line) for line in lines]
    config = json.loads((root / "runtime-config.json").read_bytes())
    worker = config["hia_worker"]
    host = config["hosts"][worker["host"]]
    target = arm["TARGETS"]["macos"]
    arm["arguments"](worker)
    require(report["gate_sha256"] == ORIGINAL and args.hepta_revision == arm["HEPTA"]
            and worker["hosted_scalar_object_profile"] == target["profile"]
            and report["scene"]["target"] == target["target"] and report["scene"]["group"] == "macos-u32"
            and report["scene"]["object_only"] is True and report["scene"]["target_executed"] is False)
    obj, = report["scene"]["checked"]
    require(obj["name"] == "hia_portable_u32_multiplied" and obj["cases"] == 15
            and obj["object_sha256"] == target["objects"][4])
    session, = report["sessions"]
    require(session["stdout_eof"] and session["exit_code"] == 0 and session["unconsumed_bytes"] == 0
            and session["normal_exit"] and "late_unknown" not in session and "close_error" not in report)
    require(all(row["phase"] != "restart_replay" for row in rows))
    require(rows[-1]["phase"] == "owner_intent" and rows[-1]["tool"] == "process_read")
    calls, jobs = gate["complete_scene_records"](report, rows, "arm64")
    require(len(jobs) == len(calls) == 21 and calls == report["original_calls"]
            and all(row["response"]["status"] == "completed" for row in calls))
    owners, requests = {}, {}
    for job, summary in jobs.items():
        owner, raw = gate["owned_record"](config, summary, worker, host)
        owners[job] = digest(raw)
        call, = [r for r in calls if gate["request_owner"](r, worker)[1] == owner["idempotency_key"]]
        gate["bind_native_owner"](owner, call, worker)
        requests[job] = gate["request_owner"](call, worker)[0]
    require(digest(gate["wire"](owners)) == args.owners_sha256)
    gate["require_owner_coverage"](calls, worker, requests)
    require(rows[-1]["arguments"]["job_id"] in jobs and set(report["owners"]) <= set(jobs))
    for job, cap in report["owners"].items():
        owner = json.loads(capture(root / (job + ".owner.json"), owners[job]))
        require(owner == cap["owner"] and cap["owner_sha256"] == owners[job])
        gate["terminal"](cap["terminal"], job)
        data = capture(root / (job + ".worker.json"), cap["stdout_sha256"])
        require(gate["bind_worker_report"](data, owner, calls, worker)["request_sha256"] == requests[job])
    return report


def main():
    require(sys.flags.isolated and sys.flags.dont_write_bytecode and not sys.flags.optimize)
    parser = argparse.ArgumentParser(allow_abbrev=False)
    for key in ("runtime", "hepta", "config", "output", "remote-root"):
        parser.add_argument("--" + key, type=Path, required=True)
    for key in ("runtime-sha256", "hepta-revision", "campaign", "report-sha256", "journal-sha256", "owners-sha256"):
        parser.add_argument("--" + key, required=True)
    parser.add_argument("--offline-only", action="store_true")
    args = parser.parse_args()
    gate, arm = lifecycle()
    prior = completed(args, gate, arm)
    if args.offline_only:
        print(json.dumps(dict(completed=len(prior["original_calls"]), captured=len(prior["owners"]))))
        return 0
    # No new scene path. The original observer checks all terminal owners and
    # their complete stdout before opening the second controller for replay.
    args.mode, args.resume_after_scene, args.resume_publication = "arm64", True, False
    report = gate["run"](args)
    capture(args.output / "report.json", args.report_sha256)
    capture(args.output / "journal.jsonl", args.journal_sha256)
    require(report["resumed_from"]["original_scene_reexecuted"] is False
            and report["resumed_from"]["gate_sha256"] == ORIGINAL
            and report["resumed_from"]["report_sha256"] == args.report_sha256
            and report["resumed_from"]["journal_sha256"] == args.journal_sha256
            and report["status"] == "PASSED" and report["original_calls"] == prior["original_calls"]
            and all(report["owners"][k] == v for k, v in prior["owners"].items())
            and len(report["checks"]) == 5 and all(report["checks"].values()))
    print(json.dumps(dict(status=report["status"], owners=len(report["owners"]))))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
