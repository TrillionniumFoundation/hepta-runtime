"""Run one separately released CPU grader owner; retain complete launch-to-exit cost."""
import argparse,json,os,resource,signal,subprocess,sys,time,traceback
from pathlib import Path
sys.dont_write_bytecode=True
sys.path.insert(0,str(Path(__file__).resolve().parent))
from grader_io import read,sha,check_pin,js,write_json,pin,tree_size
def need(x,message):
 if not x:raise RuntimeError(message)
def lower(name,soft,hard):
 old=resource.getrlimit(name)
 h=hard if old[1]==resource.RLIM_INFINITY else min(hard,old[1])
 s=min(soft,h) if old[0]==resource.RLIM_INFINITY else min(soft,h,old[0])
 resource.setrlimit(name,(s,h))
 return {"before":list(old),"after":list(resource.getrlimit(name))}
def main():
 ap=argparse.ArgumentParser();ap.add_argument("--protocol",required=True);ap.add_argument("--sha256",required=True);a=ap.parse_args()
 raw=read(a.protocol,1<<20);need(sha(raw)==a.sha256,"FINAL_PROTOCOL_SHA")
 p=json.loads(raw);need(p["status"]=="APPROVED_ONCE" and p["stage"]=="grade_saved_cells","ROOT_RELEASE_REQUIRED")
 check_pin(p["owner_pin"]);check_pin(p["outer_pin"])
 need(Path(__file__).resolve()==Path(p["outer_pin"]["path"]).resolve(),"OUTER_SOURCE_PATH")
 budget=p["budget"]
 for name,required in ((resource.RLIMIT_CPU,(budget["cpu_seconds"],budget["cpu_seconds"]+1)),
                       (resource.RLIMIT_AS,(budget["address_space_bytes"],)*2),
                       (resource.RLIMIT_FSIZE,(budget["single_output_bytes"],)*2),
                       (resource.RLIMIT_NOFILE,(128,128))):
  observed=resource.getrlimit(name)
  need(all(x==resource.RLIM_INFINITY or x>=y for x,y in zip(observed,required)),"INHERITED_BUDGET_TOO_SMALL")
 limits={"cpu":lower(resource.RLIMIT_CPU,budget["cpu_seconds"],budget["cpu_seconds"]+1),
 "as":lower(resource.RLIMIT_AS,budget["address_space_bytes"],budget["address_space_bytes"]),
 "fsize":lower(resource.RLIMIT_FSIZE,budget["single_output_bytes"],budget["single_output_bytes"]),
 "nofile":lower(resource.RLIMIT_NOFILE,128,128)}
 out=Path(p["outer_output"]);need(not out.exists() and not out.is_symlink(),"EXISTING_OUTER_EVENT")
 out.mkdir(parents=True,exist_ok=False)
 argv=[p["python_executable"],"-I","-B",p["owner_pin"]["path"],"--protocol",str(Path(a.protocol).resolve()),"--sha256",a.sha256]
 write_json(out/"OUTER_LAUNCH_INTENT.json",{"event_key":p["event_key"],"protocol_sha256":a.sha256,"argv":argv,"limits":limits,"automatic_retry":False})
 start,cpu=time.monotonic(),time.process_time();before=resource.getrusage(resource.RUSAGE_CHILDREN)
 process=None;result={"status":"FAILED_NO_RETRY","event_key":p["event_key"],"protocol_sha256":a.sha256,"owner_launches":0}
 try:
  with (out/"owner.stdout").open("xb") as so,(out/"owner.stderr").open("xb") as se:
   process=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=so,stderr=se,start_new_session=True)
   result["owner_launches"]=1
   try:result["returncode"]=process.wait(timeout=budget["outer_wall_seconds"])
   except subprocess.TimeoutExpired:
    result["timeout"]=True;os.killpg(process.pid,signal.SIGKILL);result["returncode"]=process.wait()
  result["logs_bytes"]=sum((out/n).stat().st_size for n in ("owner.stdout","owner.stderr"))
  rp=Path(p["output"])/"OWNER_RECEIPT.json"
  result["owner_receipt_pin"]=pin(rp) if rp.is_file() else None
  if result["owner_receipt_pin"]:
   received=js(result["owner_receipt_pin"]);need(received["event_key"]==p["event_key"] and received["protocol_sha256"]==a.sha256,"OWNER_RECEIPT_IDENTITY")
   result["owner_status"]=received["status"]
  else:result["owner_status"]="UNKNOWN_NO_RECEIPT"
  result["both_output_directories_bytes_before_final_receipt"]=tree_size(out)+tree_size(Path(p["output"]))
 except BaseException as e:result["error"]={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
 finally:
  if process is not None and process.poll() is None:
   os.killpg(process.pid,signal.SIGKILL);process.wait()
  after=resource.getrusage(resource.RUSAGE_CHILDREN)
  result["full_owner_and_descendant_CPU_seconds"]=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime
  result["outer_CPU_seconds_through_receipt_preparation"]=time.process_time()-cpu
  result["combined_CPU_seconds_through_receipt_preparation"]=result["full_owner_and_descendant_CPU_seconds"]+result["outer_CPU_seconds_through_receipt_preparation"]
  result["full_owner_launch_to_exit_wall_seconds"]=time.monotonic()-start
  result["descendant_peak_RSS_bytes"]=after.ru_maxrss*1024
  result["cost_scope"]="Includes complete owner process lifetime and waited descendants. Nested owner/worker costs must not be added again. Excludes this outer final JSON serialization."
 passed=(result.get("returncode")==0 and not result.get("error") and not result.get("timeout") and result.get("owner_status")=="COMPLETE" and result.get("logs_bytes",float("inf"))<=budget["log_bytes"] and result["full_owner_launch_to_exit_wall_seconds"]<=budget["outer_wall_seconds"] and result["combined_CPU_seconds_through_receipt_preparation"]<=budget["cpu_seconds"] and result["descendant_peak_RSS_bytes"]<=budget["rss_bytes"] and result.get("both_output_directories_bytes_before_final_receipt",float("inf"))+(1<<20)<=budget["total_output_bytes"])
 result["status"]="COMPLETE" if passed else "FAILED_NO_RETRY"
 need(len((json.dumps(result,ensure_ascii=False,sort_keys=True,indent=2)+"\n").encode())<=(1<<20),"FINAL_OUTER_RECEIPT_RESERVE")
 write_json(out/"OUTER_RECEIPT.json",result);print(json.dumps(result,sort_keys=True))
 return 0 if passed else 1
if __name__=="__main__":raise SystemExit(main())
