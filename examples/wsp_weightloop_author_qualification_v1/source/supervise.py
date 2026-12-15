# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Single local attempt, exclusive claim and preserved raw subprocess output."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import subprocess
import sys
import time

SOURCE = Path(__file__).resolve().parent
BASE = SOURCE.parent
ATTEMPT = BASE/"attempt_v1"

def digest(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for block in iter(lambda:f.read(1024*1024),b""):
            h.update(block)
    return h.hexdigest()

def save(name, value):
    data = (json.dumps(value,indent=2,sort_keys=True,allow_nan=False)+"\n").encode()
    with (ATTEMPT/name).open("xb") as f:
        f.write(data);f.flush();os.fsync(f.fileno())
    fd = os.open(ATTEMPT,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)

def main():
    start = time.monotonic()
    ap = argparse.ArgumentParser()
    ap.add_argument("--protocol-sha",required=True)
    ap.add_argument("--source-package-blob",required=True)
    args = ap.parse_args()
    if not re.fullmatch("[0-9a-f]{64}",args.protocol_sha):
        raise ValueError("invalid protocol identity")
    if not re.fullmatch("[0-9a-f]{40}",args.source_package_blob):
        raise ValueError("invalid immutable source package identity")
    raw = (SOURCE/"PROTOCOL.json").read_bytes()
    if hashlib.sha256(raw).hexdigest()!=args.protocol_sha:
        raise ValueError("protocol identity mismatch")
    protocol = json.loads(raw)
    if digest(SOURCE/"SOURCE_MANIFEST.json") != protocol["source_manifest_sha256"]:
        raise ValueError("source manifest mismatch")
    manifest = json.loads((SOURCE/"SOURCE_MANIFEST.json").read_text())
    for entry in manifest["files"]:
        p = SOURCE/entry["path"]
        if p.stat().st_size != entry["bytes"] or digest(p)!=entry["sha256"]:
            raise ValueError("source identity mismatch: "+entry["path"])
    cpu = min(os.sched_getaffinity(0))
    os.sched_setaffinity(0,{cpu})
    resource.setrlimit(resource.RLIMIT_AS,(512*1024*1024,512*1024*1024))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    # This directory is never removed. A second invocation cannot launch a child.
    ATTEMPT.mkdir(exist_ok=False)
    fd = os.open(BASE,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
    save("CLAIM.json",{"protocol_sha256":args.protocol_sha,
        "source_package_blob":args.source_package_blob,
        "source_manifest_sha256":protocol["source_manifest_sha256"],
        "scientific_scope":"author software and planted synthetic demo",
        "unique_attempt":"weightloop-author-qualification-5177-v1",
        "pid":os.getpid(),"one_cpu":cpu,"wall_guard":"external GNU timeout90s",
        "no_retries":True})
    env = os.environ.copy()
    for name in protocol["thread_environment"]:
        env[name] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    argv = [sys.executable,"-I","-B",str(SOURCE/"run_qualification.py"),
            "--protocol-sha",args.protocol_sha]
    save("CHILD_REQUEST.json",{"argv":argv,"cwd":str(SOURCE),
         "thread_environment":{k:env[k] for k in protocol["thread_environment"]},
         "child_cpu_seconds":60,"child_address_space_bytes":512*1024*1024,
         "child_wall_acceptance_seconds":82,"process_group":"inherits outer timeout group"})
    timed_out = False
    child = None
    try:
        with (ATTEMPT/"stdout.txt").open("xb") as out, (ATTEMPT/"stderr.txt").open("xb") as err:
            child = subprocess.Popen(argv,cwd=SOURCE,env=env,stdin=subprocess.DEVNULL,
                                     stdout=out,stderr=err,start_new_session=False)
            save("CHILD_STARTED.json",{"pid":child.pid,"elapsed_seconds":time.monotonic()-start})
            try:
                code = child.wait(timeout=max(.001,82-(time.monotonic()-start)))
            except subprocess.TimeoutExpired:
                timed_out = True
                child.kill()
                code = child.wait(timeout=3)
            out.flush();os.fsync(out.fileno())
            err.flush();os.fsync(err.fileno())
        source_after = True
        for entry in manifest["files"]:
            p = SOURCE/entry["path"]
            if p.stat().st_size!=entry["bytes"] or digest(p)!=entry["sha256"]:
                source_after = False
        result_path = ATTEMPT/"RESULTS.json"
        outcome = json.loads(result_path.read_text()) if result_path.is_file() else None
        passed = (code==0 and not timed_out and source_after and outcome is not None
                  and outcome["status"]=="PASS_AUTHOR_TESTS_AND_SYNTHETIC_DEMO")
        receipt = {"status":"PASS" if passed else "FAIL_PRESERVED",
            "child_exit_code":code,"timed_out":timed_out,
            "source_after_equal":source_after,"elapsed_seconds":time.monotonic()-start,
            "outer_cpu_seconds":time.process_time(),
            "child_rusage_cpu_seconds":resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime+resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime,
            "source_package_blob":args.source_package_blob,
            "protocol_sha256":args.protocol_sha,"child_launch_count":1,
            "archive_or_result_replay_count":0,"new_scientific_predictor_replays":0}
        save("SUPERVISOR_RECEIPT.json",receipt)
        entries = []
        for p in sorted(ATTEMPT.rglob("*")):
            if p.is_file():
                entries.append({"path":str(p.relative_to(ATTEMPT)),
                                "bytes":p.stat().st_size,"sha256":digest(p)})
        save("EVIDENCE_MANIFEST.json",{"files":entries,"status":receipt["status"]})
        print(json.dumps(receipt,sort_keys=True),flush=True)
        return 0 if passed else 1
    except BaseException as exc:
        if child is not None and child.poll() is None:
            child.kill()
            child.wait(timeout=3)
        save("SUPERVISOR_FAILURE.json",{"error":repr(exc),
            "elapsed_seconds":time.monotonic()-start,
            "child_launch_count":0 if child is None else 1})
        raise

if __name__ == "__main__":
    raise SystemExit(main())
