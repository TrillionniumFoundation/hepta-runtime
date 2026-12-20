#!/usr/bin/env python3
"""One fixed stdlib owner call; keep a real parent for the unchanged supervisor."""
from pathlib import Path
import hashlib,json,os,resource,subprocess,sys,time
ROOT=Path("/home/agent/joint196_fresh16_convex_law_posthoc_20261220_r2")
PROTOCOL=ROOT/"preparation/PROTOCOL_FROZEN.json"
EXPECTED="ec0d0702ac0c2cb75e3732e72398ec5b99e66f90d69383222ffe7f235deb706f"
FAILURE_SHA="715bcf2df1fd084bc306306e26b19b154fd337ac2d2b96a5d0fedb767aa88061"

def save_once(name,data):
    with (ROOT/name).open("x") as f:
        json.dump(data,f,sort_keys=True,indent=2);f.write("\n");f.flush();os.fsync(f.fileno())

def main():
    if len(sys.argv)!=1:raise ValueError("fixed owner accepts no arbitrary command")
    if os.getpid()<=1:raise RuntimeError("owner must have a non-init PID")
    if hashlib.sha256(PROTOCOL.read_bytes()).hexdigest()!=EXPECTED:raise ValueError("original frozen protocol changed")
    failure=ROOT/"preparation/PRE_WORKER_FAILURE_1.json"
    if hashlib.sha256(failure.read_bytes()).hexdigest()!=FAILURE_SHA:raise ValueError("original failure evidence changed")
    for name in ("LAUNCH_INTENT.private.json","LAUNCH_STARTED.private.json","SUPERVISOR_RESULT.json","run",
                 "OUTER_LAUNCH_INTENT.private.json","OUTER_RESULT.json"):
        if (ROOT/name).exists():raise RuntimeError("execution marker already exists: "+name)
    release=json.loads((ROOT/"preparation/OWNER_WRAPPER_RELEASE.json").read_bytes())
    own_hash=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    if release["status"]!="APPROVED_FIXED_OWNER_CALLER_ONLY" or release["caller_sha256"]!=own_hash or release["protocol_sha256"]!=EXPECTED:
        raise ValueError("fixed owner release mismatch")
    argv=[sys.executable,str(ROOT/"source/supervise_convex_law.py"),"--protocol",str(PROTOCOL),"--expected-protocol-sha256",EXPECTED]
    save_once("OUTER_LAUNCH_INTENT.private.json",{"event_key":"wsp4e1f-fresh16-convex-law-posthoc-v1",
        "owner_pid":os.getpid(),"owner_parent_pid":os.getppid(),"argv":argv,"original_protocol_sha256":EXPECTED,
        "prior_pre_worker_launches_failed":1,"owner_launches":1,"outer_timeout_seconds":250,
        "scientific_source_changed":False,"original_worker_markers_absent_before_owner_call":True})
    before=resource.getrusage(resource.RUSAGE_CHILDREN);t=time.monotonic();cpu=time.process_time()
    timeout=False;code=None;error=None
    with (ROOT/"OUTER.stdout").open("xb") as sout,(ROOT/"OUTER.stderr").open("xb") as serr:
        try:
            result=subprocess.run(argv,stdout=sout,stderr=serr,timeout=250,check=False,
                                  env={**os.environ,"PYTHONDONTWRITEBYTECODE":"1"})
            code=result.returncode
        except subprocess.TimeoutExpired:
            # subprocess.run kills and waits for the supervisor; its installed PDEATHSIG kills the worker.
            timeout=True;error="OUTER_TIMEOUT"
        except BaseException as failure:
            error=type(failure).__name__+": "+str(failure)
    wall=time.monotonic()-t;after=resource.getrusage(resource.RUSAGE_CHILDREN)
    child_cpu=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime
    owner_cpu=time.process_time()-cpu
    inner=json.loads((ROOT/"SUPERVISOR_RESULT.json").read_bytes()) if (ROOT/"SUPERVISOR_RESULT.json").is_file() else None
    passed=code==0 and error is None and not timeout and wall<=250 and inner is not None and inner["status"]=="COMPLETE"
    receipt={"status":"COMPLETE" if passed else "INCOMPLETE","exit_code":code,"timeout":timeout,"error":error,
        "full_owner_call_wall_seconds":wall,"full_reaped_child_cpu_seconds":child_cpu,
        "owner_cpu_sample_before_receipt_write":owner_cpu,"combined_cpu_at_sample":child_cpu+owner_cpu,
        "prior_pre_worker_launches_failed":1,"owner_launches":1,"original_protocol_sha256":EXPECTED,
        "scientific_source_changed":False,"no_repeat_after_worker_launch":True}
    save_once("OUTER_RESULT.json",receipt);print(json.dumps(receipt,sort_keys=True))
    return 0 if passed else 1

if __name__=="__main__":raise SystemExit(main())

