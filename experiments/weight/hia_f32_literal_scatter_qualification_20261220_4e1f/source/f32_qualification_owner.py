"""Owned bounded single worker; no main-server or checkpoint changes.
This new event requires its frozen protocol, a separately pinned root release
and a Library preparation receipt. It never converts absence of RESULT into0.
"""
from pathlib import Path
import argparse, hashlib, json, os, resource, signal, subprocess, sys, time, traceback

def need(v,m):
    if not v: raise ValueError(m)
def sha(b): return hashlib.sha256(b).hexdigest()
def enc(v): return (json.dumps(v,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def put(p,b):
    with p.open("xb") as f: f.write(b);f.flush();os.fsync(f.fileno())
def verified(path,pin):
    p=Path(path);s=p.lstat();need(p.is_file() and not p.is_symlink() and s.st_nlink==1,"regular unique dependency")
    b=p.read_bytes();need(len(b)==pin["bytes"] and sha(b)==pin["sha256"],"dependency identity");return b
def run(protocol,expected,release,release_sha,library,library_sha):
    pb=Path(protocol).read_bytes();need(sha(pb)==expected,"frozen protocol bytes")
    p=json.loads(pb);rb=Path(release).read_bytes();lb=Path(library).read_bytes()
    need(sha(rb)==release_sha and sha(lb)==library_sha,"release and persistence receipt bytes")
    r=json.loads(rb);saved=json.loads(lb)
    need(r["approved"] is True and r["event_key"]==p["event_key"] and r["protocol_sha256"]==expected,"explicit release")
    need(saved["saved"] is True and saved["preparation_archive_sha256"]==r["preparation_archive_sha256"],"preexecution Library checkpoint")
    need(p["status"]=="FROZEN_REQUIRES_SEPARATE_RELEASE" and p["event_key"]=="wsp4e1f-f32-scatter-undo-artificial-20261220-r1","one fixed event")
    need(str(Path(sys.executable).resolve())==p["host_files"]["python"]["path"],"owner interpreter identity")
    for row in p["source_files"]:verified(Path(p["source_root"])/row["path"],row)
    for row in p["compiler_files"]:verified(Path(p["compiler_root"])/row["path"],row)
    for row in p["host_files"].values():verified(row["path"],row)
    root=Path(p["execution_root"]);root.mkdir(mode=0o700,exist_ok=False)
    put(root/"PROTOCOL.json",pb);put(root/"ROOT_RELEASE.json",rb);put(root/"LIBRARY_PREPARATION.json",lb)
    argv=[p["host_files"]["python"]["path"],"-I","-S","-B",str(Path(p["source_root"])/"qualify_f32_scatter_once.py"),
        "--protocol",str(Path(protocol).resolve()),"--expected",expected,"--release",str(Path(release).resolve()),"--parent",str(os.getpid())]
    env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","PYTHONDONTWRITEBYTECODE":"1"}
    def limits():
        os.sched_setaffinity(0,{p["cpu"]})
        for name,value in [("CPU",(60,61)),("AS",(512<<20,512<<20)),("FSIZE",(8<<20,8<<20)),("CORE",(0,0))]:
            key=getattr(resource,"RLIMIT_"+name);old=resource.getrlimit(key)
            need(all(o==resource.RLIM_INFINITY or n<=o for n,o in zip(value,old)),"no resource limit raise")
            resource.setrlimit(key,value)
    wall=time.monotonic();own_cpu=time.process_time();before=resource.getrusage(resource.RUSAGE_CHILDREN)
    put(root/"LAUNCH_INTENT.json",enc({"event_key":p["event_key"],"argv":argv,"env":env,
        "one_worker_planned":1,"owner_wait_wall_seconds":120,"cleanup_additional_cap_seconds":5,
        "native_target_calls_planned":27,"actual_model_calls_planned":0,"automatic_retry":False}))
    process=None;error=None;cleanup=[];rc=None
    try:
        with (root/"worker.stdout").open("xb") as stdout,(root/"worker.stderr").open("xb") as stderr:
            process=subprocess.Popen(argv,cwd=root,env=env,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,
                start_new_session=True,close_fds=True,preexec_fn=limits)
            put(root/"CHILD_STARTED.json",enc({"pid":process.pid,"parent_pid":os.getpid(),"unix_ns":time.time_ns()}))
            while process.poll() is None:
                if time.monotonic()-wall>120:raise TimeoutError("owned F32 worker wait120")
                try:process.wait(timeout=1)
                except subprocess.TimeoutExpired:pass
            rc=process.returncode
    except BaseException as e:
        error={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
    finally:
        if process is not None and process.poll() is None:
            for sig,wait in [(signal.SIGTERM,2),(signal.SIGKILL,3)]:
                if process.poll() is not None:break
                try:os.killpg(process.pid,sig);cleanup.append(signal.Signals(sig).name)
                except ProcessLookupError:pass
                try:process.wait(timeout=wait)
                except subprocess.TimeoutExpired:pass
        if process is not None:rc=process.poll()
    wait_elapsed=time.monotonic()-wall
    result=None;parse_error=None;rp=root/"worker/RESULT.json"
    if rp.is_file():
        try:
            b=rp.read_bytes();need(len(b)<=2<<20,"bounded worker receipt");result=json.loads(b)
            need(isinstance(result,dict) and result["event_key"]==p["event_key"] and result["protocol_sha256"]==expected,"bound worker receipt")
        except BaseException as e:parse_error=type(e).__name__+":"+str(e);result=None
    after=resource.getrusage(resource.RUSAGE_CHILDREN)
    passed=error is None and rc==0 and result is not None and result["status"]=="COMPLETE_ARTIFICIAL_ABI_ONLY" and wait_elapsed<=120
    terminal={"schema":"hepta.f32.owned-qualification-terminal.v1","event_key":p["event_key"],
        "protocol_sha256":expected,"passed":passed,"worker_started":process is not None,
        "worker_reaped":rc is not None,"exit_code":rc,"error":error,"parse_error":parse_error,
        "cleanup_signals":cleanup,"owner_wait_elapsed_seconds":wait_elapsed,"owner_wait_deadline_satisfied":wait_elapsed<=120,
        "owner_wall_before_receipt":time.monotonic()-wall,
        "owner_CPU_before_receipt":time.process_time()-own_cpu,
        "reaped_child_CPU_seconds":after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
        "max_child_RSS_bytes":after.ru_maxrss*1024,"nested_wall_times_do_not_add":True,
        "counts":result.get("counts") if result is not None else "UNKNOWN_NOT_ZERO",
        "original_server_or_model_changed":False,"automatic_retry":False,
        "supervision_scope":"Owned worker process group; parent-death guard in worker/linker. No cgroup isolation claimed."}
    put(root/"OWNER_TERMINAL.json",enc(terminal));print(json.dumps(terminal),flush=True)
    return 0 if passed else 2
if __name__=="__main__":
    a=argparse.ArgumentParser()
    for k in ["protocol","expected","release","release-sha","library","library-sha"]:a.add_argument("--"+k,required=True)
    v=a.parse_args();sys.exit(run(v.protocol,v.expected,v.release,v.release_sha,v.library,v.library_sha))
