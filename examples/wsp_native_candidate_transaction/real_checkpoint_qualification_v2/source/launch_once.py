"""Single fixed preparation or qualification child, externally pinned request.

No native call is permitted by a preparation request. A qualification request
must additionally bind the reviewed INPUT_BINDING. This file never retries.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import time

def sha(raw): return hashlib.sha256(raw).hexdigest()
def write(path,value):
    with path.open("x") as f:
        json.dump(value,f,indent=2,sort_keys=True,allow_nan=False);f.write("\n")

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--request",type=Path,required=True)
    ap.add_argument("--request-sha256",required=True)
    a=ap.parse_args()
    raw=a.request.read_bytes()
    if sha(raw)!=a.request_sha256:raise ValueError("request identity")
    r=json.loads(raw)
    if r["schema"]!="wsp-real-transaction-single-child-request-v2" or r["mode"] not in ("prepare","qualify"):
        raise ValueError("fixed request kind")
    if r["native_hard_cap"]!=(0 if r["mode"]=="prepare" else 53):raise ValueError("mode budget")
    start=time.monotonic();deadline=start+60
    root=Path(r["transport_output"])
    os.umask(0o077);root.mkdir(parents=False,exist_ok=False)
    write(root/"CLAIM.json",{"request_sha256":sha(raw),"mode":r["mode"],"pid":os.getpid(),"no_retry":True})
    write(root/"REQUEST.json",r)
    child=None;rc=None;failure=None;timed_out=False;attempted=False
    try:
        if sha(Path(__file__).read_bytes())!=r["launcher_sha256"]:raise ValueError("launcher identity")
        for path,item in r["files"].items():
            p=Path(path)
            if p.is_symlink() or not p.is_file() or p.stat().st_size!=item["bytes"] or sha(p.read_bytes())!=item["sha256"]:
                raise ValueError("bound input/source differs: "+path)
        expected_script="prepare_evidence.py" if r["mode"]=="prepare" else "qualify_real.py"
        if Path(r["command"][2]).name!=expected_script:raise ValueError("mode entrypoint differs")
        if r["command"][1]!="-B":raise ValueError("bytecode writes disabled")
        if r["mode"]=="qualify" and "--binding-sha256" not in r["command"]:raise ValueError("reviewed input binding absent")
        cpu=min(os.sched_getaffinity(0))
        def limits():
            os.sched_setaffinity(0,{cpu})
            resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
            resource.setrlimit(resource.RLIMIT_CPU,(30,30))
            resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        env=os.environ.copy();env.pop("PYTHONPATH",None);env.pop("PYTHONHOME",None)
        env["PYTHONDONTWRITEBYTECODE"]="1"
        write(root/"BEFORE_CHILD.json",{"attempted_process_upper_bound":1,"cpu":cpu,
            "RLIMIT_CPU":30,"RLIMIT_AS":268435456,"wall_seconds":60,"native_hard_cap":r["native_hard_cap"]})
        with (root/"stdout.log").open("xb") as out,(root/"stderr.log").open("xb") as err:
            attempted=True
            child=subprocess.Popen(r["command"],cwd=r["cwd"],env=env,stdout=out,stderr=err,
                stdin=subprocess.DEVNULL,start_new_session=True,preexec_fn=limits)
            write(root/"CHILD_STARTED.json",{"pid":child.pid,"request_sha256":sha(raw)})
            try:rc=child.wait(timeout=max(0,deadline-time.monotonic()))
            except subprocess.TimeoutExpired:
                timed_out=True;os.killpg(child.pid,signal.SIGKILL);rc=child.wait(timeout=10)
    except BaseException as e:
        failure={"type":type(e).__name__,"message":str(e)[:4096]}
        if child is not None and child.poll() is None:
            os.killpg(child.pid,signal.SIGKILL);rc=child.wait(timeout=10)
    finally:
        write(root/"RECEIPT.json",{"schema":"wsp-real-transaction-outer-receipt-v2","request_sha256":sha(raw),
            "mode":r["mode"],"launch_attempted":attempted,"child_pid":None if child is None else child.pid,
            "returncode":rc,"timed_out":timed_out,"failure":failure,"elapsed_seconds":time.monotonic()-start,
            "new_model_solver_training_calls":0,"no_retry":True,
            "native_upper_bound_if_child_accounting_missing":r["native_hard_cap"] if attempted else 0})
    if failure is not None or timed_out or rc!=0:raise SystemExit(1)

if __name__=="__main__":main()
