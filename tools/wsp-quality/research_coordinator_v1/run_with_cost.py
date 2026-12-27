"""Run one coordinator qualifier process and meter that process plus its children."""
import argparse,hashlib,json,os,resource,subprocess,sys,time
from pathlib import Path
def main():
 p=argparse.ArgumentParser();p.add_argument("--source",required=True);p.add_argument("--inputs",required=True);p.add_argument("--output",required=True)
 a=p.parse_args();source=Path(a.source).resolve(strict=True);output=Path(a.output).absolute()
 assert not output.exists()
 argv=[sys.executable,str(source/"qualify_coordinator.py"),"--source",str(source),"--inputs",str(Path(a.inputs).resolve(strict=True)),"--output",str(output)]
 before=resource.getrusage(resource.RUSAGE_CHILDREN);wall=time.monotonic();start=time.time_ns()
 stdout=output.parent/"QUALIFICATION.stdout.private.json";stderr=output.parent/"QUALIFICATION.stderr.private.log"
 with stdout.open("xb") as out,stderr.open("xb") as err:
  failure=None
  try:
   result=subprocess.run(argv,cwd=source,stdout=out,stderr=err,timeout=90,
       env={**os.environ,"PYTHONDONTWRITEBYTECODE":"1"})
   exit_code=result.returncode
  except Exception as e:
   failure={"exception":type(e).__name__,"message":str(e)}
   exit_code=124 if isinstance(e,subprocess.TimeoutExpired) else 1
 end=resource.getrusage(resource.RUSAGE_CHILDREN)
 report={"schema":"hepta.wsp.research-coordinator-complete-process-cost.v1","argv":argv,
    "exit_code":exit_code,"wrapper_observed_failure":failure,"started_ns":str(start),"finished_ns":str(time.time_ns()),
    "CPU_user_seconds":end.ru_utime-before.ru_utime,"CPU_system_seconds":end.ru_stime-before.ru_stime,
    "CPU_total_seconds":end.ru_utime+end.ru_stime-before.ru_utime-before.ru_stime,
    "wall_seconds":time.monotonic()-wall,"max_RSS_KiB":end.ru_maxrss,
    "scope":"entire new qualifier process plus all waited CLI children; excludes this outer wrapper, source preparation, later archive/readback and agent/tool service costs",
    "per_command_costs_are_subsets_not_additive_to_this_total":True}
 for key,f in (("stdout",stdout),("stderr",stderr)):
  b=f.read_bytes();report[key]={"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
 private=output.parent/"COMPLETE_PROCESS_COST.private.json"
 b=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode()
 with private.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
 public={k:v for k,v in report.items() if k!="argv"}
 public["private_process_receipt"]={"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
 public["command_role"]="qualify_coordinator.py on explicit source, input and output directories; exact argv retained privately"
 with (output.parent/"COMPLETE_PROCESS_COST.public.json").open("x") as f:json.dump(public,f,sort_keys=True,indent=2);f.write("\n");f.flush();os.fsync(f.fileno())
 print(json.dumps(public,sort_keys=True))
 raise SystemExit(exit_code)
if __name__=="__main__":main()
