# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""One source-bound attempt; timeout kills owned group, subreaper closes descendants."""
import argparse
import ctypes
import json
import os
from pathlib import Path
import platform
import resource
import signal
import subprocess
import sys
import time
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from durable import identity,verify_seal,write_json

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("phase",choices=("build","qualify"))
    ap.add_argument("--source-seal-sha256",required=True)
    ap.add_argument("--protocol-sha256",required=True)
    ap.add_argument("--build-binding-sha256")
    a=ap.parse_args()
    seal=verify_seal(HERE)
    raw=(HERE/"PROTOCOL_FROZEN.json").read_bytes()
    if seal["sha256"]!=a.source_seal_sha256 or identity(raw)["sha256"]!=a.protocol_sha256:
        raise ValueError("root-reviewed source/protocol bytes required")
    p=json.loads(raw);root=Path(p["task_root"])
    if root.resolve(strict=True)!=root or HERE!=root/"source_v1":
        raise ValueError("canonical task-owned source namespace")
    rt=p["runtime"];runtime=Path(rt["python"])
    if (runtime.resolve(strict=True)!=Path(sys.executable).resolve(strict=True)
        or identity(runtime.read_bytes())!=rt["image"]
        or platform.python_version()!=rt["version"]
        or platform.machine()!="x86_64" or sys.byteorder!="little"):
        raise ValueError("exact runtime image/version")
    if 0 not in os.sched_getaffinity(0):
        raise ValueError("CPU0 must be actually available")
    os.sched_setaffinity(0,{0});os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    libc=ctypes.CDLL(None,use_errno=True)
    if libc.prctl(36,1,0,0,0)!=0:
        raise OSError(ctypes.get_errno(),"PR_SET_CHILD_SUBREAPER")
    lim=p["limits"][a.phase]
    attempt=root/(a.phase+"_attempt_v1")
    if a.phase=="qualify":
        binding=a.build_binding_sha256
        if binding is None or len(binding)!=64 or any(x not in "0123456789abcdef" for x in binding):
            raise ValueError("exact root-approved new build binding required")
        if identity((root/"build_attempt_v1/output/BUILD_BINDING.json").read_bytes())["sha256"]!=binding:
            raise ValueError("original build binding")
    elif a.build_binding_sha256 is not None:
        raise ValueError("new build cannot reuse earlier image")
    attempt.mkdir(mode=0o700,exist_ok=False)
    out=attempt/"output"
    argv=[str(runtime),"-I","-S","-B",str(HERE/("build.py" if a.phase=="build" else "qualify_native.py")),
          "--out",str(out)]
    if a.phase=="build":
        argv+=["--compiler-root",p["compiler"]["root"],"--support-root",str(HERE/"support")]
    else:
        argv+=["--target",str(root/"build_attempt_v1/output"),"--build-binding-sha256",a.build_binding_sha256]
    start=time.monotonic();child=None;started=False;error=None;reaped=[];all_reaped=False
    stdout=stderr=None;result_pin=None
    def child_limits():
        resource.setrlimit(resource.RLIMIT_AS,(lim["address_space_bytes"],)*2)
        resource.setrlimit(resource.RLIMIT_CPU,(lim["cpu_seconds"],)*2)
        resource.setrlimit(resource.RLIMIT_FSIZE,(64<<20,)*2)
        resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    def interrupted(signum,frame):
        raise RuntimeError("owner signal "+str(signum))
    signal.signal(signal.SIGTERM,interrupted);signal.signal(signal.SIGINT,interrupted)
    write_json(attempt/"CLAIM.json",{"source_seal":seal,"protocol":identity(raw),"argv":argv,
        "limits":lim,"no_retry":True,
        "limit_scope":"child inherited RLIMIT_AS/CPU/FSIZE; outer H cgroup separate"})
    try:
        stdout=(attempt/"stdout.log").open("xb");stderr=(attempt/"stderr.log").open("xb")
        write_json(attempt/"CHILD_INTENT.json",{"launch_attempt_upper_bound":1,
            "new_native_calls_upper_bound":104 if a.phase=="qualify" else 0,
            "new_builds_upper_bound":1 if a.phase=="build" else 0})
        env=dict(os.environ);env.update(PYTHONDONTWRITEBYTECODE="1",OMP_NUM_THREADS="1",
            OPENBLAS_NUM_THREADS="1",MKL_NUM_THREADS="1")
        child=subprocess.Popen(argv,cwd=HERE,env=env,stdin=subprocess.DEVNULL,
            stdout=stdout,stderr=stderr,close_fds=True,start_new_session=True,preexec_fn=child_limits)
        started=True
        write_json(attempt/"CHILD_STARTED.json",{"pid":child.pid,"limits":lim})
        code=child.wait(timeout=lim["wall_seconds"])
        if code!=0:
            raise RuntimeError("original child return code "+str(code))
        result_name="BUILD_BINDING.json" if a.phase=="build" else "COMPLETE.json"
        result=(out/result_name).read_bytes()
        if len(result)>65536:
            raise ValueError("bounded completion result")
        result_pin=identity(result)
        if a.phase=="qualify":
            r=json.loads((out/"RESULTS.json").read_bytes())
            if (r["status"]!="PASS_SYNTHETIC_Q32_ONLY" or r["native_calls_attempted"]!=104
                or r["native_calls_returned"]!=104 or len(r["records"])!=104
                or not all(x["pass"] for x in r["records"])):
                raise ValueError("whole fixed qualification completion")
        if time.monotonic()-start>lim["wall_seconds"]:
            raise TimeoutError("result acceptance deadline")
    except BaseException as exc:
        error={"type":type(exc).__name__,"message":str(exc)[:4096]}
    finally:
        signal.signal(signal.SIGTERM,signal.SIG_IGN);signal.signal(signal.SIGINT,signal.SIG_IGN)
        if child is not None and child.poll() is None:
            try:os.killpg(child.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            try:child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                error=error or {"type":"CleanupIncomplete","message":"direct child"}
        deadline=time.monotonic()+3
        while time.monotonic()<deadline:
            try:
                pid,status=os.waitpid(-1,os.WNOHANG)
            except ChildProcessError:
                all_reaped=True;break
            if pid:
                reaped.append({"pid":pid,"wait_status":status});continue
            children=Path("/proc/self/task/"+str(os.getpid())+"/children").read_text().split()
            for value in children:
                try:os.kill(int(value),signal.SIGKILL)
                except ProcessLookupError:pass
            time.sleep(.01)
        if not all_reaped:
            error=error or {"type":"CleanupIncomplete","message":"owned descendants remain"}
        for stream in (stdout,stderr):
            if stream is not None:
                stream.flush();os.fsync(stream.fileno());stream.close()
    record={"schema":"wsp-hia-q32-difference-owner-result-v1",
        "status":"COMPLETED" if error is None else "FAIL_OR_UNRESOLVED",
        "phase":a.phase,"source_seal":seal,"protocol":identity(raw),
        "child_started":started,"child_returncode":None if child is None else child.returncode,
        "direct_child_reaped":not started or child.returncode is not None,
        "all_descendants_reaped":all_reaped,"adopted_reaped":reaped,
        "error":error,"result":result_pin,"wall_seconds":time.monotonic()-start,
        "new_native_calls_upper_bound":104 if started and a.phase=="qualify" else 0,
        "old_kernel_calls":0,"model_calls":0,"DP_calls":0,"no_retry":True}
    write_json(attempt/"OWNER_RESULT.json",record)
    print(json.dumps(record,sort_keys=True),flush=True)
    if error is not None:
        raise SystemExit(1)

if __name__=="__main__":
    main()
