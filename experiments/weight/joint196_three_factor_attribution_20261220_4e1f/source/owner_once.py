"""Real owning parent for supervisor death protection; one launch, no retry."""
import json,os,resource,subprocess,sys,time
from support import ROOT,THREAD_KEYS,need,validate_bindings,write_once
def main():
    start=time.monotonic();before=resource.getrusage(resource.RUSAGE_CHILDREN)
    for name in ("OUTER_LAUNCH_INTENT.json","OUTER_RESULT.json","LAUNCH_INTENT.json","LAUNCH_STARTED.json","SUPERVISOR_RESULT.json","run"):
        need(not (ROOT/name).exists(),"single owner marker "+name)
    p,binding=validate_bindings();command=[sys.executable,"-B",str(ROOT/"launch_once.py")]
    write_once(ROOT/"OUTER_LAUNCH_INTENT.json",{"event_key":p["event_key"],"owner_pid":os.getpid(),
             "command":command,"binding":binding,"no_retry":True})
    rc=None;error=None
    try:
        with (ROOT/"SUPERVISOR.stdout").open("xb") as out,(ROOT/"SUPERVISOR.stderr").open("xb") as err:
            child=subprocess.run(command,stdout=out,stderr=err,timeout=195,
                 env={**os.environ,**{k:"1" for k in THREAD_KEYS},"PYTHONDONTWRITEBYTECODE":"1"})
            rc=child.returncode
    except BaseException as err:error=type(err).__name__+": "+str(err)
    after=resource.getrusage(resource.RUSAGE_CHILDREN)
    result={"status":"OWNER_COMPLETE" if rc==0 and error is None else "OWNER_INCOMPLETE",
       "event_key":p["event_key"],"exit_code":rc,"exception":error,"outer_wall_seconds":time.monotonic()-start,
       "nested_child_cpu_seconds":after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
       "nested_cpu_do_not_add_to_supervisor":True,"no_retry":True}
    write_once(ROOT/"OUTER_RESULT.json",result);print(json.dumps(result,sort_keys=True))
    return 0 if rc==0 and error is None else 1
if __name__=="__main__":raise SystemExit(main())

