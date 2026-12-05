#!/usr/bin/env python3
"""Run only the three frozen source-control files under the original owner.

No native product, MCP, provider, whole Runtime inventory, or deployment runs.
The fixed manifest contains only permitted explicit source paths. Each group
receives the existing 120-second qualification plus 3-second cleanup limit.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import time
import types

OWNER_SHA = "36946082b3345f45ee2b28f1f810a22936d182a586cd0404154dfb01b3bd53a2"
GROUPS = (
    ("scope-49", "test_hia_current_runtime_source_scope.py", 49),
    ("workspace-31", "test_hia_current_installed_workspace_scope_adapter.py", 31),
    ("hook-18", "test_hia_current_workspace_artifact_hook.py", 18),
)
def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)+"\n").encode()
def whole(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def physical(s):
    return [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def read(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError("ordinary one-link source required")
        chunks=[]
        while True:
            block=os.read(fd,1024*1024)
            if not block: break
            chunks.append(block)
        raw=b"".join(chunks)
        if physical(before)!=physical(os.fstat(fd)) or physical(before)!=physical(path.lstat()) or len(raw)!=before.st_size:
            raise ValueError("source changed during complete read")
        return raw,physical(before)
    finally: os.close(fd)
def create(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())
def snapshot(base,manifest):
    rows={}
    for row in manifest["files"]:
        name=row["path"]
        if name.startswith("/") or any(p in ("",".","..") for p in name.split("/")):
            raise ValueError("fixed relative manifest required")
        if "hia_current_native_agent_loaded" in name:
            raise ValueError("prohibited path outside source controls")
        raw,stamp=read(base/name)
        if whole(raw)!=row["pin"] or stat.S_IMODE(stamp[2])!=0o644:
            raise ValueError("frozen source differs: "+name)
        rows[name]={"pin":whole(raw),"physical":stamp}
    return rows
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--base",type=Path,required=True)
    p.add_argument("--manifest",type=Path,required=True)
    p.add_argument("--manifest-sha256",required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    base=a.base.absolute()
    if base != base.resolve() or a.output.parent != base/"evidence":
        raise ValueError("new output in the fixed private domain required")
    raw,_=read(a.manifest)
    if hashlib.sha256(raw).hexdigest()!=a.manifest_sha256:
        raise ValueError("frozen request manifest differs")
    manifest=json.loads(raw)
    if manifest["groups"]!=[list(row) for row in GROUPS] or manifest["qualification_seconds"]!=120 or manifest["cleanup_seconds"]!=3:
        raise ValueError("original finite groups and budgets required")
    a.output.mkdir()
    started=time.monotonic_ns()
    report={"schema":"hepta.runtime.workspace-artifact-hook-finite-controls.v1",
            "status":"FAILED","fixture_only":True,"native_commands":0,"mcp_calls":0,
            "provider_calls":0,"original_business_45_executed":False,
            "original_native_artifact_26_executed":False,"parent_qualification":False,
            "groups":[],"manifest":whole(raw)}
    try:
        before=snapshot(base,manifest)
        create(a.output/"SOURCE-BEFORE.json",encoded(before))
        owner_path=base/"evidence/ORIGINAL-OWNER.py"
        owner_raw,_=read(owner_path)
        if hashlib.sha256(owner_raw).hexdigest()!=OWNER_SHA:
            raise ValueError("original owner differs")
        owner=types.ModuleType("original_finite_control_owner")
        owner.__file__=str(owner_path); owner.__package__=""
        exec(compile(owner_raw,str(owner_path),"exec"),owner.__dict__)
        for name,test,count in GROUPS:
            folder=a.output/name; folder.mkdir()
            result=owner.run_owned(
                [sys.executable,"-I","-B",str(base/"source/tests"/test),"-v"],
                cwd=base/"source",env={"PATH":os.environ.get("PATH","/usr/bin:/bin"),
                                     "LANG":"C.UTF-8","LC_ALL":"C.UTF-8",
                                     "PYTHONDONTWRITEBYTECODE":"1"},
                stdout_path=folder/"stdout",stderr_path=folder/"stderr",
                receipt_path=folder/"OWNER.json",
                qualification_seconds=120,cleanup_seconds=3)
            originals={}
            for leaf in ("stdout","stderr","OWNER.json","OWNER.json.request.json",
                         "OWNER.json.stdout.log","OWNER.json.stderr.log"):
                path=folder/leaf
                if path.exists():
                    member,stamp=read(path)
                    originals[leaf]={"pin":whole(member),"physical":stamp}
            err=(folder/"stderr").read_bytes()
            count_marker=("Ran %d tests" % count).encode()
            cleanup=result.get("cleanup",{})
            passed=(result.get("status")=="OWNED_PROCESS_COMPLETED"
                    and result.get("returncode")==0
                    and result.get("supervisor_returncode")==0
                    and result.get("exit_observed_before_deadline") is True
                    and result.get("timed_out") is False
                    and cleanup.get("complete") is True
                    and cleanup.get("observed_echild") is True
                    and cleanup.get("leader_reaped") is True
                    and cleanup.get("remaining_direct_children")==[]
                    and cleanup.get("errors")==[]
                    and count_marker in err and err.rstrip().endswith(b"OK"))
            report["groups"].append({"name":name,"test":test,"expected_methods":count,
                                     "passed":passed,"owner":result,"originals":originals})
            create(folder/"READBACK.json",encoded(report["groups"][-1]))
            print(json.dumps({"group":name,"passed":passed,"status":result.get("status"),
                              "child_returncode":result.get("returncode")}),flush=True)
        after=snapshot(base,manifest)
        create(a.output/"SOURCE-AFTER.json",encoded(after))
        if after!=before: raise ValueError("complete original source identity changed")
        report["source_before"]=before; report["source_after"]=after
        report["source_stable"]=True
        if all(row["passed"] for row in report["groups"]):
            report["status"]="PASS"
    except BaseException as error:
        report["error"]=type(error).__name__+": "+str(error)
    finally:
        report["elapsed_ns"]=time.monotonic_ns()-started
        create(a.output/"RESULT.json",encoded(report))
    print(json.dumps({"status":report["status"],"result":str(a.output/"RESULT.json"),
                      "elapsed_ns":report["elapsed_ns"]}),flush=True)
    return 0 if report["status"]=="PASS" else 1
if __name__=="__main__":
    raise SystemExit(main())
