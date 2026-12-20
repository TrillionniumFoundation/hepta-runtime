"""One fixed-scope worker, bounded process accounting, no retry."""
from pathlib import Path
import json,os,resource,subprocess,sys,time
from support import ROOT,THREAD_KEYS,need,validate_bindings,write_once
from pinned_parent_death_guard import install
def proc_usage(pid):
    try:
        text=Path("/proc/"+str(pid)+"/stat").read_text();fields=text[text.rfind(")")+2:].split()
        cpu=(int(fields[11])+int(fields[12]))/os.sysconf("SC_CLK_TCK")
        rss=int(fields[21])*os.sysconf("SC_PAGE_SIZE")
        return cpu,rss
    except FileNotFoundError:return 0.0,0
def main():
    start=time.monotonic();cpu0=time.process_time();guard=install(os.getppid())
    for name in ("LAUNCH_INTENT.json","LAUNCH_STARTED.json","SUPERVISOR_RESULT.json","run"):
        need(not (ROOT/name).exists(),"unique first launch "+name)
    p,binding=validate_bindings()
    free=os.statvfs(ROOT).f_bavail*os.statvfs(ROOT).f_frsize
    need(free>=536870912,"512 MiB free output gate")
    command=[sys.executable,"-B",str(ROOT/"run_factorial.py"),str(os.getpid())]
    write_once(ROOT/"LAUNCH_INTENT.json",{"event_key":p["event_key"],"command":command,"binding":binding,
          "parent_guard":guard,"free_bytes":free,"no_retry":True})
    before=resource.getrusage(resource.RUSAGE_CHILDREN)
    worker=None;rc=None;termination=None;exception=None;sample_peak_rss=0
    try:
        with (ROOT/"WORKER.stdout").open("xb") as out,(ROOT/"WORKER.stderr").open("xb") as err:
            worker=subprocess.Popen(command,stdout=out,stderr=err,start_new_session=True,
                       env={**os.environ,**{k:"1" for k in THREAD_KEYS},"PYTHONDONTWRITEBYTECODE":"1"})
            write_once(ROOT/"LAUNCH_STARTED.json",{"event_key":p["event_key"],"worker_pid":worker.pid})
            while worker.poll() is None:
                worker_cpu,rss=proc_usage(worker.pid);sample_peak_rss=max(sample_peak_rss,rss)
                wall=time.monotonic()-start;total_cpu=worker_cpu+time.process_time()-cpu0
                if wall>180 or total_cpu>120 or rss>536870912:
                    termination="WALL_CAP" if wall>180 else ("TOTAL_CPU_CAP" if total_cpu>120 else "WORKER_RSS_CAP")
                    worker.kill();break
                time.sleep(.05)
            rc=worker.wait()
    except BaseException as err:
        exception=type(err).__name__+": "+str(err)
        if worker is not None and worker.poll() is None:worker.kill();worker.wait()
    after=resource.getrusage(resource.RUSAGE_CHILDREN)
    child_cpu=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime
    identity_error=None
    try:
        _,end=validate_bindings();need(end==binding,"bindings after worker unchanged")
    except BaseException as err:identity_error=type(err).__name__+": "+str(err)
    result=json.loads((ROOT/"run/RESULT.json").read_bytes()) if (ROOT/"run/RESULT.json").is_file() else None
    output_bytes=sum(f.stat().st_size for f in (ROOT/"run").rglob("*") if f.is_file()) if (ROOT/"run").exists() else 0
    wall=time.monotonic()-start;own_cpu=time.process_time()-cpu0;maxrss=after.ru_maxrss*1024
    ok=(rc==0 and termination is None and exception is None and identity_error is None and
        wall<=180 and own_cpu+child_cpu<=120 and maxrss<=536870912 and output_bytes<=134217728 and
        result is not None and result["status"]=="COMPLETE_PENDING_SUPERVISOR")
    receipt={"status":"COMPLETE" if ok else "INCOMPLETE","event_key":p["event_key"],"exit_code":rc,
        "termination":termination,"supervisor_exception":exception,"identity_recheck_error":identity_error,
        "supervisor_entry_to_final_check_wall_seconds":wall,"full_worker_cpu_seconds":child_cpu,
        "supervisor_cpu_seconds_before_receipt":own_cpu,"combined_cpu_seconds":own_cpu+child_cpu,
        "worker_peak_rss_bytes":maxrss,"worker_sampled_peak_rss_bytes":sample_peak_rss,
        "output_bytes":output_bytes,"bindings":binding,"posthoc":True,"quality_admission":False,"no_retry":True}
    write_once(ROOT/"SUPERVISOR_RESULT.json",receipt);print(json.dumps(receipt,sort_keys=True))
    return 0 if ok else 1
if __name__=="__main__":raise SystemExit(main())

