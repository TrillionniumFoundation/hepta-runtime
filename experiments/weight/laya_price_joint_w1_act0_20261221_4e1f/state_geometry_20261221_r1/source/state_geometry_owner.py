"""One bounded local owner for the state-preserving PRICE geometry audit."""
from pathlib import Path
import argparse,hashlib,json,os,resource,signal,stat,subprocess,sys,time,traceback
PROCESS_START=time.monotonic()-(time.clock_gettime(time.CLOCK_BOOTTIME)-int(Path('/proc/self/stat').read_text().rsplit(')',1)[1].split()[19])/os.sysconf('SC_CLK_TCK'))
def sha(b):return hashlib.sha256(b).hexdigest()
def enc(x):return (json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def need(x,s):
 if not x:raise ValueError(s)
def save(p,x):
 b=enc(x)
 with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
def pin(p,h):
 need(not p.is_symlink() and p.is_file(),"REGULAR_PIN");b=p.read_bytes();need(sha(b)==h,"PIN_SHA:"+str(p));return json.loads(b)
def read_process(pid):
 try:
  s=Path("/proc")/str(pid);fields=(s/"stat").read_text().rsplit(")",1)[1].split()
  cpu=(int(fields[11])+int(fields[12]))/os.sysconf("SC_CLK_TCK")
  rss=int((s/"statm").read_text().split()[1])*os.sysconf("SC_PAGE_SIZE")
  children=(s/"task"/str(pid)/"children").read_text().strip()
  return {"cpu_seconds":cpu,"rss_bytes":rss,"children":children}
 except FileNotFoundError:return None
def main():
 p=argparse.ArgumentParser();p.add_argument("--protocol",required=True);p.add_argument("--protocol-sha256",required=True);a=p.parse_args()
 root=Path(a.protocol).parent;protocol=pin(Path(a.protocol),a.protocol_sha256)
 need(protocol["status"]=="ROOT_RELEASED_ONE_STATE_GEOMETRY_EVENT" and protocol["execution_authorized"] is True,"ROOT_AUTHORIZATION")
 contract=pin(root/protocol["contract"]["path"],protocol["contract"]["sha256"])
 release=pin(root/protocol["release"]["path"],protocol["release"]["sha256"])
 need(release["event_key"]==contract["event_key"] and release["contract_sha256"]==protocol["contract"]["sha256"] and release["execution_authorized"] is True,"ROOT_RELEASE_BINDING")
 sm=pin(root/contract["source_manifest"]["path"],contract["source_manifest"]["sha256"])
 for x in sm["files"]:
  b=(root/x["path"]).read_bytes();need(len(b)==x["bytes"] and sha(b)==x["sha256"],"SOURCE")
 r=contract["resources"];need(str(Path(sys.executable).resolve())==contract["runtime"]["executable"],"PYTHON")
 need(os.statvfs(root).f_bavail*os.statvfs(root).f_frsize>=r["minimum_free_bytes"],"FREE_DISK")
 resource.setrlimit(resource.RLIMIT_CPU,(r["CPU_soft_seconds"],r["CPU_hard_seconds"]))
 resource.setrlimit(resource.RLIMIT_AS,(r["AS_bytes"],r["AS_bytes"]));resource.setrlimit(resource.RLIMIT_FSIZE,(r["per_file_bytes"],r["per_file_bytes"]));resource.setrlimit(resource.RLIMIT_CORE,(0,0));os.umask(0o077)
 if hasattr(os,"sched_setaffinity"):os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
 try:os.nice(15)
 except PermissionError:pass
 out=root/"run";out.mkdir(mode=0o700);save(out/"OWNER_INTENT.json",{"event_key":contract["event_key"],"protocol_sha256":a.protocol_sha256,"contract_sha256":protocol["contract"]["sha256"],"parent_pid":os.getpid(),"automatic_retry":False,"scope":"OLD32_STATE_PRESERVATION_ONLY_NO_MODEL_OR_480"})
 cmd=[sys.executable,"-I","-B",str(root/"source/state_geometry_worker.py"),"--contract",str(root/protocol["contract"]["path"]),"--contract-sha256",protocol["contract"]["sha256"],"--output",str(out),"--parent",str(os.getpid())]
 started=PROCESS_START
 process=None;reason=None;maxrss=0
 try:
  with (out/"stdout.log").open("xb") as stdout,(out/"stderr.log").open("xb") as stderr:
   process=subprocess.Popen(cmd,stdout=stdout,stderr=stderr,start_new_session=True,cwd=root,env={"PATH":"/usr/bin:/bin","PYTHONDONTWRITEBYTECODE":"1","CUDA_VISIBLE_DEVICES":"","HIP_VISIBLE_DEVICES":"","ROCR_VISIBLE_DEVICES":"",**contract["runtime"]["thread_env"]})
   save(out/"WORKER_DISPATCH.json",{"pid":process.pid,"argv":cmd,"event_key":contract["event_key"]})
   while process.poll() is None:
    elapsed=time.monotonic()-started;s=read_process(process.pid)
    total=sum(p.stat().st_size for p in out.rglob("*") if p.is_file())
    own=resource.getrusage(resource.RUSAGE_SELF);cpu=own.ru_utime+own.ru_stime+(s["cpu_seconds"] if s else 0)
    if s:maxrss=max(maxrss,s["rss_bytes"])
    if elapsed>r["wall_seconds"]:reason="WALL_CAP"
    elif cpu>r["CPU_soft_seconds"]:reason="COMBINED_CPU_CAP"
    elif total>r["output_bytes"]:reason="OUTPUT_CAP"
    elif s and s["rss_bytes"]>r["RSS_bytes"]:reason="WORKER_RSS_CAP"
    elif s and s["children"]:reason="UNEXPECTED_CHILD"
    if reason:
     os.killpg(process.pid,signal.SIGKILL);break
    time.sleep(.05)
   code=process.wait(timeout=5)
  own=resource.getrusage(resource.RUSAGE_SELF);ch=resource.getrusage(resource.RUSAGE_CHILDREN)
  cpu=own.ru_utime+own.ru_stime+ch.ru_utime+ch.ru_stime
  if cpu>r["CPU_soft_seconds"]:reason=reason or "FINAL_COMBINED_CPU_CAP"
  if ch.ru_maxrss*1024>r["RSS_bytes"]:reason=reason or "FINAL_WORKER_RSS_CAP"
  if time.monotonic()-started>r["wall_seconds"]:reason=reason or "FINAL_WALL_CAP"
  identity_error=None
  try:
   for x in sm["files"]:
    b=(root/x["path"]).read_bytes();need(len(b)==x["bytes"] and sha(b)==x["sha256"],"FINAL_SOURCE")
   pin(root/protocol["contract"]["path"],protocol["contract"]["sha256"])
   pin(Path(a.protocol),a.protocol_sha256)
   pin(root/protocol["release"]["path"],protocol["release"]["sha256"])
  except BaseException as e:identity_error={"type":type(e).__name__,"message":str(e)}
  result=None;parse_error=None
  try:
   result=json.loads((out/"RESULT.json").read_bytes());need(type(result)is dict,"RESULT_OBJECT")
   complete=json.loads((out/"COMPLETE.json").read_bytes());need(complete["status"]=="COMPLETE" and complete["result"]["sha256"]==sha((out/"RESULT.json").read_bytes()),"WORKER_COMPLETE_PIN")
  except BaseException as e:parse_error={"type":type(e).__name__,"message":str(e)}
  # Finish source/terminal verification and hash all worker outputs before the final cost sample.
  existing=[{"path":str(p.relative_to(out)),"bytes":p.stat().st_size,"sha256":sha(p.read_bytes())} for p in sorted(out.rglob("*")) if p.is_file()]
  own=resource.getrusage(resource.RUSAGE_SELF);ch=resource.getrusage(resource.RUSAGE_CHILDREN)
  cpu=own.ru_utime+own.ru_stime+ch.ru_utime+ch.ru_stime;elapsed=time.monotonic()-started
  if cpu>r["CPU_soft_seconds"]:reason=reason or "FINAL_POST_VERIFICATION_CPU_CAP"
  if elapsed>r["wall_seconds"]:reason=reason or "FINAL_POST_VERIFICATION_WALL_CAP"
  if ch.ru_maxrss*1024>r["RSS_bytes"]:reason=reason or "FINAL_WORKER_RSS_CAP"
  ok=code==0 and reason is None and identity_error is None and parse_error is None and result.get("status")=="COMPLETE_STATE_PRESERVATION_GEOMETRY_ONLY" and (out/"COMPLETE.json").is_file()
  terminal={"schema":"wsp.price-state-geometry-owner.v1","status":"COMPLETE" if ok else "INCOMPLETE_NO_AUTOMATIC_RETRY","exit_code":code,"stop_reason":reason,"identity_recheck_error":identity_error,"terminal_parse_error":parse_error,"CPU_seconds_combined":cpu,"wall_seconds":elapsed,"worker_peak_rss_observed_bytes":maxrss,"worker_peak_rss_wait_bytes":ch.ru_maxrss*1024,"counts":result.get("counts") if result else None,"automatic_retry":False,"event_key":contract["event_key"]}
  # Include the actual terminal and self-excluded manifest bytes before claiming success.
  terminal["timing_excludes_final_receipt_and_manifest_serialization"] = True
  terminal["HIA_native_calls"] = 0
  terminal["incomplete_counts_not_assumed_zero"] = True
  def project_output(t):
   tb=enc(t);files=existing+[{"path":"OWNER_RESULT.json","bytes":len(tb),"sha256":sha(tb)}]
   m={"files":files,"file_bytes_before_manifest":sum(x["bytes"] for x in files),"scope":"ALL_EXISTING_OUTPUTS_EXCEPT_THIS_SELF_MANIFEST"}
   return tb,m,sum(x["bytes"] for x in files)+len(enc(m))
  tb,m,total=project_output(terminal)
  if total>r["output_bytes"]:
   ok=False;terminal["status"]="INCOMPLETE_NO_AUTOMATIC_RETRY";terminal["stop_reason"]=terminal["stop_reason"] or "FINAL_OUTPUT_CAP"
   tb,m,total=project_output(terminal)
  with (out/"OWNER_RESULT.json").open("xb") as f:f.write(tb);f.flush();os.fsync(f.fileno())
  save(out/"MANIFEST.json",m)
  print(json.dumps(terminal,sort_keys=True));return 0 if ok else 1
 except BaseException as e:
  if process is not None and process.poll() is None:
   os.killpg(process.pid,signal.SIGKILL);process.wait(timeout=5)
  if not (out/"OWNER_EXCEPTION.json").exists():save(out/"OWNER_EXCEPTION.json",{"type":type(e).__name__,"error":str(e),"traceback":traceback.format_exc(),"automatic_retry":False,"worker_pid":process.pid if process else None})
  raise
if __name__=="__main__":raise SystemExit(main())
