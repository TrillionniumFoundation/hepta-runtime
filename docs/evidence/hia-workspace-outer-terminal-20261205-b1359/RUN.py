#!/usr/bin/env python3
"""Two frozen source-only comparisons under the unchanged original 120+3 owner."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
import traceback
import types

OWNER_SHA = "36946082b3345f45ee2b28f1f810a22936d182a586cd0404154dfb01b3bd53a2"
CASES = (
    ("original-40369", "original/tests/hia_current_installed_workspace_toolchain.py", 1, 10),
    ("candidate-1c6ae", "v2-source/tests/hia_current_installed_workspace_toolchain.py", 0, 0),
)
def encoded(value):
    return (json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def pin(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def stamp(s):
    return [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def read(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1:
            raise ValueError("ordinary one-link fixed file required")
        chunks=[]
        while True:
            part=os.read(fd,1<<20)
            if not part:break
            chunks.append(part)
        raw=b"".join(chunks)
        if len(raw)!=before.st_size or stamp(before)!=stamp(os.fstat(fd)) or stamp(before)!=stamp(path.lstat()):
            raise ValueError("physical bytes changed during complete read")
        return raw,stamp(before)
    finally:os.close(fd)
def create(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(raw);f.flush();os.fsync(f.fileno())
def snapshot(base,manifest):
    result={}
    expected={"original/tests/hia_current_installed_workspace_toolchain.py",
              "v2-source/tests/hia_current_installed_workspace_toolchain.py",
              "test_outer_terminal.py","ORIGINAL-OWNER.py","RUN.py"}
    if set(manifest["files"])!=expected:raise ValueError("only five explicit files admitted")
    for name in sorted(expected):
        raw,physical=read(base/name)
        if pin(raw)!=manifest["files"][name] or stat.S_IMODE(physical[2])!=0o644:
            raise ValueError("registered source bytes or mode differ: "+name)
        result[name]={"pin":pin(raw),"physical":physical}
    return result
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base",type=Path,required=True)
    ap.add_argument("--manifest-sha256",required=True)
    a=ap.parse_args();base=a.base.absolute()
    if base!=base.resolve(strict=True):raise ValueError("canonical private source root required")
    manifest_raw,_=read(base/"INTENT.json")
    if hashlib.sha256(manifest_raw).hexdigest()!=a.manifest_sha256:
        raise ValueError("intent differs")
    manifest=json.loads(manifest_raw)
    if (manifest["cases"]!=[list(c) for c in CASES] or
        manifest["qualification_seconds"]!=120 or manifest["cleanup_seconds"]!=3):
        raise ValueError("original limits and exact old/new cases required")
    output=base/"evidence"/"comparison-v1"
    output.parent.mkdir(exist_ok=True)
    output.mkdir()
    started=time.monotonic_ns()
    report={"schema":"hepta.runtime.workspace-outer-terminal-controls.v1",
            "status":"UNSETTLED","intent":pin(manifest_raw),"fixture_only":True,
            "product_native_calls":0,"mcp_calls":0,"provider_calls":0,
            "business_45_executed":False,"artifact_26_executed":False,
            "parent_qualification":False,"running_candidate_changed":False,
            "cases":[]}
    rc=1
    try:
        before=snapshot(base,manifest)
        create(output/"SOURCE-BEFORE.json",encoded(before))
        owner_raw,_=read(base/"ORIGINAL-OWNER.py")
        if hashlib.sha256(owner_raw).hexdigest()!=OWNER_SHA:raise ValueError("original owner differs")
        owner=types.ModuleType("original_120_second_fixture_owner")
        owner.__file__=str(base/"ORIGINAL-OWNER.py");owner.__package__=""
        exec(compile(owner_raw,owner.__file__,"exec"),owner.__dict__)
        for label,subject,expected_returncode,failures in CASES:
            folder=output/label;folder.mkdir()
            row={"case":label,"subject":subject,"expected_original_returncode":expected_returncode,
                 "expected_unittest_failures":failures}
            report["cases"].append(row)
            result=owner.run_owned(
                [sys.executable,"-I","-B",str(base/"test_outer_terminal.py"),"--subject",str(base/subject)],
                cwd=base,env={"PATH":os.environ.get("PATH","/usr/bin:/bin"),
                             "LANG":"C.UTF-8","LC_ALL":"C.UTF-8","PYTHONDONTWRITEBYTECODE":"1"},
                stdout_path=folder/"stdout",stderr_path=folder/"stderr",receipt_path=folder/"OWNER.json",
                qualification_seconds=120,cleanup_seconds=3)
            row["owner_result"]=result
            originals={}
            for name in ("stdout","stderr","OWNER.json","OWNER.json.request.json",
                         "OWNER.json.stdout.log","OWNER.json.stderr.log"):
                raw,physical=read(folder/name)
                originals[name]={"pin":pin(raw),"physical":physical}
            row["originals"]=originals
            cleanup=result.get("cleanup",{})
            closed=(result.get("subreaper_enabled") is True and result.get("event_overflow") is False and
                    cleanup.get("complete") is True and cleanup.get("observed_echild") is True and
                    cleanup.get("leader_reaped") is True and cleanup.get("deadline_exceeded") is False and
                    cleanup.get("remaining_direct_children")==[] and cleanup.get("errors")==[] and
                    type(cleanup.get("elapsed_ns")) is int and 0<=cleanup["elapsed_ns"]<=3_000_000_000)
            row["original_owner_closed"]=closed
            stderr,_=read(folder/"stderr");stdout,_=read(folder/"stdout")
            matches=re.findall(rb"Ran ([0-9]+) tests? in ",stderr)
            if (not closed or result.get("returncode")!=expected_returncode or
                result.get("timed_out") is not False or result.get("exit_observed_before_deadline") is not True or
                matches!=[b"10"] or stdout):
                raise ValueError("actual original finite outcome or custody differs: "+label)
            if failures:
                if b"FAILED (failures=10)" not in stderr or b"ERROR:" in stderr:
                    raise ValueError("old exact ten failing observations were not reproduced")
            elif not stderr.endswith(b"\nOK\n"):
                raise ValueError("new original ten methods did not all pass")
            row["comparison_observation_complete"]=True
        after=snapshot(base,manifest)
        create(output/"SOURCE-AFTER.json",encoded(after))
        if after!=before:raise ValueError("source changed through the original owners")
        report["status"]="EXPECTED_ORIGINAL_FAILURE_AND_CANDIDATE_PASS_OBSERVED"
        report["original_failure_retained"]=True
        report["all_fixed_sources_unchanged"]=True
        rc=0
    except BaseException as error:
        report["error"]={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()}
    finally:
        report["elapsed_ns"]=time.monotonic_ns()-started
        create(output/"RESULT.json",encoded(report))
        print(json.dumps({"status":report["status"],"result":str(output/"RESULT.json"),
                          "result_pin":pin((output/"RESULT.json").read_bytes())},sort_keys=True),flush=True)
    return rc
if __name__=="__main__":raise SystemExit(main())
