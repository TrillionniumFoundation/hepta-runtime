# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""One direct child per explicit phase; closed limits, complete kill/reap, no automatic retry."""
import argparse,os,resource,signal,subprocess,sys,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from axis1_io import need,parse,canonical,identity,sha,checked_read,read_current,write_new,new_directory,MiB,fsync_dir
from run_task import verify_source,ROOT
PYTHON=Path("/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12")
PYTHON_PIN={"bytes":21233840,"sha256":"869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"}
LIMITS={"qualify":{"directory":"qualify_attempt_v1","wall":15,"cpu_soft":10,"cpu_hard":12,"memory":256*MiB},
        "consume":{"directory":"consume_attempt_v1","wall":85,"cpu_soft":60,"cpu_hard":65,"memory":768*MiB}}

def child_limits(limits):
    os.umask(0o077);os.sched_setaffinity(0,{0})
    resource.setrlimit(resource.RLIMIT_CPU,(limits["cpu_soft"],limits["cpu_hard"]))
    resource.setrlimit(resource.RLIMIT_AS,(limits["memory"],limits["memory"]))
    resource.setrlimit(resource.RLIMIT_FSIZE,(32*MiB,32*MiB))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))

def reap(proc):
    if proc is None:return False
    if proc.poll() is None:
        proc.terminate()
        try:proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill();proc.wait(timeout=3)
    else:proc.wait()
    return proc.returncode is not None

def output_complete(attempt,phase,seal):
    output=attempt/"evidence";complete=read_current(output/"COMPLETE.json",MiB)
    c=parse(complete)
    need(c["source_seal"]==seal and c["phase"]==phase and c["native_pending"] is None,
         "source-bound closed child result")
    manifest=checked_read(output/"MANIFEST.json",c["manifest"],MiB)
    result=checked_read(output/"RESULTS.json",c["results"],4*MiB)
    m,r=map(parse,(manifest,result));expected=0 if phase=="qualify" else 6
    need(c["new_native_calls"]==c["new_native_returns"]==expected
         and r["source_seal"]==seal and r["phase"]==phase and c["status"]==r["status"],
         "complete exact per-phase call budget")
    need(r["status"]==("PASS_48_EXACT_Q32_BOUNDARY_EXAMPLES" if phase=="qualify"
                      else "COMPLETE_REAL_HISTORY_DOMAIN_CONSUMPTION"),"fixed terminal status")
    if phase=="qualify":need(r["cases"]==48 and r["native_calls"]==0,"exact48 pure arithmetic checks")
    else:need(r["new_native_calls"]==r["new_native_returns"]==6 and r["new_physical_weight_edits"]==0,
              "six pure history-gate returns, no physical edit")
    files=m["files"]
    need(set(files)=={p.relative_to(output).as_posix() for p in output.rglob("*") if p.is_file()}
         -{"MANIFEST.json","COMPLETE.json"} and len(files)<=256,"whole bounded child output closure")
    total=0
    for name,pin in files.items():
        need(type(name) is str and not name.startswith("/") and "\\" not in name
             and all(x not in ("",".","..") for x in name.split("/")),"safe output member")
        total+=len(checked_read(output/name,pin,4*MiB))
    need(total==m["stored_bytes"]<=16*MiB,"whole child output bytes")
    return identity(complete),identity(result)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--phase",choices=LIMITS,required=True)
    p.add_argument("--source-seal-sha256",required=True)
    p.add_argument("--source-manifest-blob",required=True)
    p.add_argument("--root-go-sha256")
    a=p.parse_args()
    need(len(a.source_manifest_blob)==40 and all(x in "0123456789abcdef" for x in a.source_manifest_blob),
         "exact immutable root-reviewed source manifest blob")
    seal,_=verify_source(a.source_seal_sha256)
    checked_read(PYTHON,PYTHON_PIN,32*MiB)
    need(Path(sys.executable).resolve()==PYTHON and sys.version_info[:3]==(3,12,16),
         "exact original interpreter")
    go=b""
    if a.phase=="consume":
        need(a.root_go_sha256 is not None,"consume requires exact root GO")
        go=sys.stdin.buffer.read(MiB+1)
        need(len(go)<=MiB and sha(go)==a.root_go_sha256,"exact bounded root GO bytes")
        need(parse(go)["source_manifest_blob"]==a.source_manifest_blob,"root GO uses same immutable source manifest")
    else:need(a.root_go_sha256 is None,"qualification has no real-data GO")
    limits=LIMITS[a.phase];attempt=ROOT/limits["directory"]
    new_directory(attempt);new_directory(attempt/"evidence")
    command=[str(PYTHON),"-I","-S","-B",str(HERE/"run_task.py"),"--phase",a.phase,
             "--source-seal-sha256",a.source_seal_sha256]
    if a.phase=="consume":command+=["--root-go-sha256",a.root_go_sha256]
    start=time.monotonic();proc=None;reaped=False;timed_out=False;error=None;complete=result=None
    intent={"schema":"wsp-real-history-single-child-intent-v1","phase":a.phase,"source_seal":seal,
      "source_manifest_blob":a.source_manifest_blob,"command":command,"limits":limits,
      "launch_attempt_upper_bound":1,"new_native_call_upper_bound":0 if a.phase=="qualify" else 6,
      "old_kernel_model_DP_calls":0,"root_GO":identity(go) if go else None,"no_retry":True}
    write_new(attempt/"OWNER_INTENT.json",canonical(intent))
    stdout=stderr=None
    try:
        stdout=open(attempt/"child.stdout","xb");stderr=open(attempt/"child.stderr","xb")
        proc=subprocess.Popen(command,cwd=str(attempt),env={"PATH":"/usr/bin:/bin","PYTHONDONTWRITEBYTECODE":"1"},
            stdin=subprocess.PIPE,stdout=stdout,stderr=stderr,close_fds=True,
            start_new_session=False,preexec_fn=lambda:child_limits(limits))
        write_new(attempt/"CHILD_STARTED.json",canonical({"pid":proc.pid,"launch_count":1,"phase":a.phase}))
        try:proc.communicate(input=go,timeout=limits["wall"])
        except subprocess.TimeoutExpired:
            timed_out=True;reaped=reap(proc);raise TimeoutError("single child wall bound")
        reaped=proc.returncode is not None
        need(reaped and type(proc.returncode) is int and proc.returncode==0,"direct child reaped exit0 required")
        complete,result=output_complete(attempt,a.phase,seal)
        verify_source(a.source_seal_sha256)
    except BaseException as exc:
        error={"type":type(exc).__name__,"message":str(exc)[:1200]}
    finally:
        if proc is not None and not reaped:
            try:reaped=reap(proc)
            except BaseException as exc:
                error={"type":"REAP_FAILURE","message":str(exc)[:1200]}
        for stream in (stdout,stderr):
            if stream is not None:
                stream.flush();os.fsync(stream.fileno());stream.close()
    logs={}
    for name in ("stdout","stderr"):
        path=attempt/("child."+name)
        if path.exists():logs[name]=identity(read_current(path,MiB))
    success=error is None and reaped and proc is not None and proc.returncode==0 and complete is not None
    receipt={"schema":"wsp-real-history-single-owner-result-v1",
      "status":"SUCCEEDED_AND_REAPED" if success else "FAILED_OR_INDETERMINATE_NO_RETRY",
      "phase":a.phase,"source_seal":seal,"source_manifest_blob":a.source_manifest_blob,
      "launch_attempt_upper_bound":int(proc is not None),"child_pid":None if proc is None else proc.pid,
      "reaped":reaped,"exit_code":None if proc is None else proc.returncode,
      "timed_out":timed_out,"error":error,"complete":complete,"results":result,"logs":logs,
      "owner_wall_seconds":time.monotonic()-start,"no_retry":True,
      "new_native_possible_upper_bound":0 if a.phase=="qualify" else (6 if proc is not None else 0),
      "all_descendant_quiescence_claimed":False,"scope":"one direct child, source does not fork; H owns outer group",
      "no_old_kernel_model_DP_calls":True,"production_writes":0}
    write_new(attempt/"OWNER_RESULT.json",canonical(receipt))
    fsync_dir(attempt)
    print(canonical(receipt).decode(),flush=True)
    return 0 if success else 1
if __name__=="__main__":raise SystemExit(main())
