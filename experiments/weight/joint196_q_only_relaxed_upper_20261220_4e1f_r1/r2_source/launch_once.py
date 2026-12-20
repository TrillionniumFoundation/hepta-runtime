#!/usr/bin/env python3
from pathlib import Path
import json, os, resource, subprocess, sys, time
from support import ROOT,require,validate_bindings,write_once
from pinned_parent_death_guard import install

def proc_cpu(pid):
    try:
        s=Path("/proc/"+str(pid)+"/stat").read_text()
        f=s[s.rfind(")")+2:].split()
        return (int(f[11])+int(f[12]))/os.sysconf("SC_CLK_TCK")
    except FileNotFoundError:
        return 0.0

def main():
    start=time.monotonic();cpu0=time.process_time()
    guard=install(os.getppid())
    for name in ("LAUNCH_INTENT.json","LAUNCH_STARTED.json","SUPERVISOR_RESULT.json","run"):
        require(not (ROOT/name).exists(),"single launch marker "+name)
    p,binding=validate_bindings()
    free=os.statvfs(ROOT).f_bavail*os.statvfs(ROOT).f_frsize
    require(free>=268435456,"256 MiB free disk")
    argv=[sys.executable,"-B",str(ROOT/"run_relaxation.py"),str(os.getpid())]
    write_once(ROOT/"LAUNCH_INTENT.json",{"event_key":p["event_key"],"argv":argv,
        "bindings":binding,"parent_guard":guard,"free_bytes":free,"no_retry":True})
    before=resource.getrusage(resource.RUSAGE_CHILDREN)
    worker=None;termination=None;rc=None;exception=None
    try:
        with (ROOT/"WORKER.stdout").open("xb") as out,(ROOT/"WORKER.stderr").open("xb") as err:
            worker=subprocess.Popen(argv,stdout=out,stderr=err,start_new_session=True,
                env={**os.environ,"PYTHONDONTWRITEBYTECODE":"1","OPENBLAS_NUM_THREADS":"1",
                     "OMP_NUM_THREADS":"1","MKL_NUM_THREADS":"1","NUMEXPR_NUM_THREADS":"1"})
            write_once(ROOT/"LAUNCH_STARTED.json",{"event_key":p["event_key"],"worker_pid":worker.pid})
            while worker.poll() is None:
                wall=time.monotonic()-start
                total=proc_cpu(worker.pid)+time.process_time()-cpu0
                if wall>180 or total>120:
                    termination="WALL_CAP" if wall>180 else "TOTAL_CPU_CAP"
                    worker.kill();break
                time.sleep(.05)
            rc=worker.wait()
    except BaseException as error:
        exception=type(error).__name__+": "+str(error)
        if worker is not None and worker.poll() is None:
            worker.kill();worker.wait()
    after=resource.getrusage(resource.RUSAGE_CHILDREN)
    child_cpu=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime
    identity_error=None
    try:
        _,end=validate_bindings();require(end==binding,"bindings unchanged after child")
    except BaseException as error:
        identity_error=type(error).__name__+": "+str(error)
    result=None
    if (ROOT/"run/RESULT.json").is_file():
        result=json.loads((ROOT/"run/RESULT.json").read_bytes())
    output_bytes=sum(f.stat().st_size for f in (ROOT/"run").rglob("*") if f.is_file()) if (ROOT/"run").exists() else 0
    wall=time.monotonic()-start;parent_cpu=time.process_time()-cpu0
    ok=(rc==0 and exception is None and termination is None and identity_error is None
        and wall<=180 and child_cpu+parent_cpu<=120 and output_bytes<=67108864
        and result is not None and result["status"]=="COMPLETE_PENDING_SUPERVISOR")
    receipt={"status":"COMPLETE" if ok else "INCOMPLETE","event_key":p["event_key"],
        "exit_code":rc,"termination":termination,"supervisor_exception":exception,
        "identity_recheck_error":identity_error,"supervisor_entry_to_final_check_wall_seconds":wall,
        "full_child_cpu_seconds":child_cpu,"supervisor_cpu_seconds_before_receipt":parent_cpu,
        "combined_cpu_at_sample":child_cpu+parent_cpu,"worker_peak_rss_bytes":after.ru_maxrss*1024,
        "output_bytes":output_bytes,"bindings":binding,"posthoc":True,
        "quality_admission":False,"no_retry":True}
    write_once(ROOT/"SUPERVISOR_RESULT.json",receipt)
    print(json.dumps(receipt,sort_keys=True))
    return 0 if ok else 1

if __name__=="__main__":
    raise SystemExit(main())

