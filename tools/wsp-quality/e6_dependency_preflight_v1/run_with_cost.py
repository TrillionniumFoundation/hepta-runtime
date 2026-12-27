"""Meter the complete four-scenario process and its waited inspect CLI child."""
import argparse,json,os,resource,subprocess,sys,time,hashlib
from pathlib import Path
def main():
 p=argparse.ArgumentParser();p.add_argument("--source",required=True);p.add_argument("--output",required=True)
 a=p.parse_args();src=Path(a.source).resolve(strict=True);out=Path(a.output).absolute();assert not out.exists()
 argv=[sys.executable,str(src/"qualify_dependencies.py"),"--source",str(src),"--output",str(out)]
 env={**os.environ,"PYTHONDONTWRITEBYTECODE":"1","OPENBLAS_NUM_THREADS":"1","OMP_NUM_THREADS":"1","MKL_NUM_THREADS":"1"}
 before=resource.getrusage(resource.RUSAGE_CHILDREN);start=time.time_ns();wall=time.monotonic()
 with (out.parent/"QUALIFICATION.stdout.private.json").open("xb") as so,(out.parent/"QUALIFICATION.stderr.private.log").open("xb") as se:
  error=None
  try:code=subprocess.run(argv,cwd=src,stdout=so,stderr=se,timeout=120,env=env).returncode
  except Exception as e:error={"exception":type(e).__name__,"message":str(e)};code=124 if isinstance(e,subprocess.TimeoutExpired) else 1
 after=resource.getrusage(resource.RUSAGE_CHILDREN)
 data={"schema":"hepta.wsp.e6-dependency-complete-process-cost.v1","exit_code":code,"wrapper_error":error,
  "started_ns":str(start),"finished_ns":str(time.time_ns()),"CPU_user_seconds":after.ru_utime-before.ru_utime,
  "CPU_system_seconds":after.ru_stime-before.ru_stime,"CPU_total_seconds":after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
  "wall_seconds":time.monotonic()-wall,"max_RSS_KiB":after.ru_maxrss,
  "thread_environment":{k:env[k] for k in ("OPENBLAS_NUM_THREADS","OMP_NUM_THREADS","MKL_NUM_THREADS")},
  "scope":"Complete qualification process plus waited CLI child; excludes this wrapper, source/input preparation, archives/transfers and agent/provider costs",
  "inner_body_costs_are_subsets":True}
 for n in ("QUALIFICATION.stdout.private.json","QUALIFICATION.stderr.private.log"):
  b=(out.parent/n).read_bytes();data[n]={"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
 for name,value in (("COMPLETE_PROCESS_COST.public.json",data),("EXECUTION.private.json",{"argv":argv,"cost":data})):
  with (out.parent/name).open("x") as f:json.dump(value,f,sort_keys=True,indent=2);f.write("\n");f.flush();os.fsync(f.fileno())
 print(json.dumps(data,sort_keys=True));raise SystemExit(code)
if __name__=="__main__":main()
