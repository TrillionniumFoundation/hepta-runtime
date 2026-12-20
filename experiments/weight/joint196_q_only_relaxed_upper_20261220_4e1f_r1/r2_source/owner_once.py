#!/usr/bin/env python3
"""Real owning parent for the unmodified supervisor and its parent-death guard."""
import json, os, resource, subprocess, sys, time
from support import ROOT,require,validate_bindings,write_once

def main():
    start=time.monotonic();before=resource.getrusage(resource.RUSAGE_CHILDREN)
    for name in ("OUTER_LAUNCH_INTENT.json","OUTER_RESULT.json","LAUNCH_INTENT.json",
                 "LAUNCH_STARTED.json","SUPERVISOR_RESULT.json","run"):
        require(not (ROOT/name).exists(),"one owner launch marker "+name)
    p,binding=validate_bindings()
    command=[sys.executable,"-B",str(ROOT/"launch_once.py")]
    write_once(ROOT/"OUTER_LAUNCH_INTENT.json",{"event_key":p["event_key"],
        "owner_pid":os.getpid(),"command":command,"bindings":binding,
        "no_retry":True,"purpose":"Maintain a real live parent for the supervisor's existing guard."})
    rc=None;error=None
    try:
        with (ROOT/"SUPERVISOR.stdout").open("xb") as out,(ROOT/"SUPERVISOR.stderr").open("xb") as err:
            child=subprocess.run(command,stdout=out,stderr=err,timeout=195,
                env={**os.environ,"PYTHONDONTWRITEBYTECODE":"1","OPENBLAS_NUM_THREADS":"1",
                     "OMP_NUM_THREADS":"1","MKL_NUM_THREADS":"1","NUMEXPR_NUM_THREADS":"1"})
            rc=child.returncode
    except BaseException as exc:
        error=type(exc).__name__+": "+str(exc)
    after=resource.getrusage(resource.RUSAGE_CHILDREN)
    result={"event_key":p["event_key"],"exit_code":rc,"exception":error,
        "outer_wall_seconds":time.monotonic()-start,
        "nested_child_cpu_seconds":after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
        "status":"OWNER_COMPLETE" if rc==0 and error is None else "OWNER_INCOMPLETE",
        "nested_cost_do_not_add_to_supervisor_cost":True,"no_retry":True}
    write_once(ROOT/"OUTER_RESULT.json",result)
    print(json.dumps(result,sort_keys=True))
    return 0 if rc==0 and error is None else 1

if __name__=="__main__":
    raise SystemExit(main())

