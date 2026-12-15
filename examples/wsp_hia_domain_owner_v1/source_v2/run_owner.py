# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""One original build OR one new-gate qualification; never replay a pending call."""
import argparse,json,os,platform,resource,signal,subprocess,sys,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from durable import checked,directory_sync,new_directory,sha,verify_source,write_json

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("action",choices=("build","qualify"))
    ap.add_argument("--protocol-sha256",required=True)
    ap.add_argument("--publication-commit",required=True)
    ap.add_argument("--build-binding-sha256")
    a=ap.parse_args()
    if len(a.publication_commit)!=40 or any(x not in "0123456789abcdef" for x in a.publication_commit):
        raise ValueError("root-verified published commit required")
    p=verify_source(HERE,(HERE/"PROTOCOL.json").read_bytes(),a.protocol_sha256)
    rt=p["runtime"]
    if (Path(sys.executable).resolve()!=Path(rt["python"]).resolve()
            or platform.python_version()!=rt["version"]
            or sys.byteorder!="little" or platform.machine()!="x86_64"):
        raise ValueError("fixed Python/platform differs")
    checked(Path(rt["python"]),rt["python_image"],33554432)
    if 0 not in os.sched_getaffinity(0):
        raise ValueError("fixed CPU0 unavailable")
    os.sched_setaffinity(0,{0})
    os.umask(0o077)
    lim=p["limits"][a.action]
    resource.setrlimit(resource.RLIMIT_AS,(lim["address_space_bytes"],)*2)
    resource.setrlimit(resource.RLIMIT_CPU,(lim["cpu_seconds"],)*2)
    resource.setrlimit(resource.RLIMIT_FSIZE,(16777216,)*2)
    root=HERE.parent
    if str(root)!=p["task_root"] or root.resolve(strict=True)!=root:
        raise ValueError("fixed private task namespace differs")
    if a.action=="qualify":
        pin=a.build_binding_sha256
        if pin is None or len(pin)!=64 or any(c not in "0123456789abcdef" for c in pin):
            raise ValueError("root-authenticated original build binding required")
        if sha((root/"build_attempt_v1/output/BUILD_BINDING.json").read_bytes())!=pin:
            raise ValueError("original build binding differs")
    elif a.build_binding_sha256 is not None:
        raise ValueError("build cannot select an earlier image")
    attempt=new_directory(root/(a.action+"_attempt_v1"))
    output=new_directory(attempt/"output")
    start=time.monotonic()
    launched=started=0
    child=None
    error=None
    logs=[]
    result_pin=None
    argv=[rt["python"],"-I","-S","-B",str(HERE/("build_gate.py" if a.action=="build" else "qualify_gate.py")),
          "--protocol-sha256",a.protocol_sha256,"--out",str(output)]
    if a.action=="qualify":
        argv+=["--build",str(root/"build_attempt_v1/output"),
               "--build-binding-sha256",a.build_binding_sha256]
    write_json(attempt/"CLAIM.json",{"schema":"wsp-domain-owner-attempt-v1",
        "action":a.action,"key":p["keys"][a.action],"argv":argv,
        "publication_commit":a.publication_commit,"protocol_sha256":a.protocol_sha256,
        "build_binding_sha256":a.build_binding_sha256,"no_retry":True})
    try:
        write_json(attempt/"CHILD_INTENT.json",{"launch_attempt_upper_bound":1,
            "new_gate_call_possible_upper_bound":52 if a.action=="qualify" else 0,
            "build_possible_upper_bound":1 if a.action=="build" else 0})
        launched=1
        for name in ("stdout.log","stderr.log"):
            logs.append((attempt/name).open("xb"))
        env=dict(os.environ)
        env.update({"PYTHONDONTWRITEBYTECODE":"1","OMP_NUM_THREADS":"1",
                    "OPENBLAS_NUM_THREADS":"1","MKL_NUM_THREADS":"1"})
        child=subprocess.Popen(argv,cwd=HERE,env=env,stdin=subprocess.DEVNULL,
            stdout=logs[0],stderr=logs[1],start_new_session=True,close_fds=True)
        started=1
        write_json(attempt/"CHILD_STARTED.json",{"pid":child.pid,"started":1,"limits":lim})
        code=child.wait(timeout=max(.001,lim["child_wall_seconds"]-(time.monotonic()-start)))
        if code!=0:
            raise RuntimeError("original child nonzero "+str(code))
        role="BUILD_BINDING.json" if a.action=="build" else "COMPLETE.json"
        raw=(output/role).read_bytes()
        if len(raw)>65536:
            raise ValueError("bounded original result required")
        result_pin={"bytes":len(raw),"sha256":sha(raw)}
        if a.action=="qualify":
            r=json.loads((output/"RESULTS.json").read_bytes())
            if (r["status"]!="PASS_SYNTHETIC_DOMAIN_MATRIX" or r["returned_calls"]!=52
                    or r["passed_cases"]!=52 or r["attempted_calls_upper_bound"]!=52
                    or r["protocol_sha256"]!=a.protocol_sha256
                    or r["build_binding_sha256"]!=a.build_binding_sha256):
                raise ValueError("fixed matrix completion differs")
        if time.monotonic()-start>lim["child_wall_seconds"]:
            raise TimeoutError("result acceptance deadline")
    except BaseException as e:
        error={"type":type(e).__name__,"message":str(e)[:4096]}
    finally:
        if child is not None and child.poll() is None:
            try:
                os.killpg(child.pid,signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                child.wait(timeout=2)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(child.pid,signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    child.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    error=error or {"type":"CleanupIncomplete","message":"direct child not reaped"}
        for stream in logs:
            try:
                stream.flush()
                os.fsync(stream.fileno())
                stream.close()
            except BaseException as e:
                error=error or {"type":type(e).__name__,"message":str(e)[:4096]}
        directory_sync(attempt)
    record={"schema":"wsp-domain-gate-owner-result-v1",
        "status":"COMPLETED" if error is None else "FAILURE_OR_UNRESOLVED_RETAINED",
        "action":a.action,"key":p["keys"][a.action],"protocol_sha256":a.protocol_sha256,
        "launch_attempt_upper_bound":launched,"child_started":started,
        "child_returncode":child.returncode if child is not None else None,
        "direct_child_reaped":child is not None and child.poll() is not None,
        "all_descendant_quiescence_claimed":False,
        "native_call_possible_upper_bound":52*launched if a.action=="qualify" else 0,
        "build_possible_upper_bound":launched if a.action=="build" else 0,
        "result_identity":result_pin,"error":error,"wall_seconds":time.monotonic()-start,
        "old_kernel_calls":0,"model_calls":0,"DP_calls":0,"solver_calls":0,
        "scope":"result deadline excludes final log fsync/receipt; H timeout is separate",
        "no_retry":True}
    write_json(attempt/"OWNER_RESULT.json",record)
    print(json.dumps(record,sort_keys=True),flush=True)
    if error is not None:
        raise SystemExit(1)

if __name__=="__main__":
    main()
