"""One bounded, create-only owner for fixed14 Phase B; no training dispatch."""
from pathlib import Path
import argparse,json,os,resource,signal,subprocess,sys,time,traceback
from experiment_support import load_approved,read_stable,unique_json,canonical,sha,verify_manifest
PROCESS_START=time.monotonic()-(time.clock_gettime(time.CLOCK_BOOTTIME)-int(Path("/proc/self/stat").read_text().rsplit(")",1)[1].split()[19])/os.sysconf("SC_CLK_TCK"))
def save(p,x):
 with p.open("xb") as f:f.write(canonical(x));f.flush();os.fsync(f.fileno())
def need(v,m):
 if not v:raise ValueError(m)
def process_stats(pid):
 try:
  p=Path("/proc")/str(pid);v=(p/"stat").read_text().rsplit(")",1)[1].split()
  cpu=(int(v[11])+int(v[12]))/os.sysconf("SC_CLK_TCK")
  rss=0
  for line in (p/"status").read_text().splitlines():
   if line.startswith("VmRSS:"):rss=int(line.split()[1])*1024
  children=(p/"task"/str(pid)/"children").read_text().strip()
  return {"CPU":cpu,"RSS":rss,"children":children}
 except FileNotFoundError:return None
def main(protocol_path):
 p,c,ph=load_approved(protocol_path,"phase_B_fixed14")
 root=Path(c["owner_directory"]);out=Path(c["output_directory"]);limits=c["resources"]
 need(root.is_absolute() and root.parent.resolve()==root.parent and out==root/"worker","OUTPUT_PATHS")
 need(limits["CPU_seconds"]==180 and limits["wall_seconds"]==240 and limits["output_bytes"]==134217728,"RESOURCE_CONTRACT")
 verify_manifest(c["source_manifest_pin"]);verify_manifest(c["input_manifest_pin"])
 need(str(Path(sys.executable).resolve())==c["python_executable"],"FROZEN_EXECUTABLE")
 need(os.statvfs(root.parent).f_bavail*os.statvfs(root.parent).f_frsize>=c["minimum_free_bytes"],"MINIMUM_FREE_SPACE")
 resource.setrlimit(resource.RLIMIT_CORE,(0,0));os.umask(0o077)
 os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
 if os.nice(0)<15:os.nice(15-os.nice(0))
 root.mkdir(mode=0o700)
 save(root/"OWNER_INTENT.json",{"event_key":c["event_key"],"protocol_sha256":ph,"owner_calls":1,
  "phase":"phase_B_fixed14","automatic_retry":False,"maximum_unique_artifacts":14,"maximum_rows_per_artifact":480,
  "new_fit_encoder_or_native_authorized":False})
 env=os.environ.copy();env.update(OMP_NUM_THREADS="1",OPENBLAS_NUM_THREADS="1",MKL_NUM_THREADS="1",NUMEXPR_NUM_THREADS="1",
  PYTHONHASHSEED="0",PYTHONDONTWRITEBYTECODE="1",HF_HUB_OFFLINE="1",TRANSFORMERS_OFFLINE="1",USE_TF="0",
  CUDA_VISIBLE_DEVICES="",HIP_VISIBLE_DEVICES="",ROCR_VISIBLE_DEVICES="")
 bootstrap="import sys,runpy,pathlib; p=sys.argv.pop(1); sys.path.insert(0,str(pathlib.Path(p).parent)); sys.argv[0]=p; runpy.run_path(p,run_name='__main__')"
 argv=[sys.executable,"-I","-B","-c",bootstrap,c["worker_pin"]["path"],"--protocol",str(Path(protocol_path).resolve()),"--expected-parent",str(os.getpid())]
 before=resource.getrusage(resource.RUSAGE_CHILDREN);proc=None;stop=None;rss_peak=0;terminal=None
 try:
  with (root/"worker.stdout").open("xb") as stdout,(root/"worker.stderr").open("xb") as stderr:
   proc=subprocess.Popen(argv,env=env,stdout=stdout,stderr=stderr,start_new_session=True)
   save(root/"WORKER_DISPATCH.json",{"pid":proc.pid,"argv":argv,"event_key":c["event_key"]})
   while proc.poll() is None:
    s=process_stats(proc.pid);own=resource.getrusage(resource.RUSAGE_SELF)
    total_cpu=own.ru_utime+own.ru_stime+(s["CPU"] if s else 0)
    output=sum(x.stat().st_size for x in root.rglob("*") if x.is_file())
    if s:rss_peak=max(rss_peak,s["RSS"])
    if time.monotonic()-PROCESS_START>limits["wall_seconds"]:stop="WALL_CAP"
    elif total_cpu>limits["CPU_seconds"]:stop="COMBINED_CPU_CAP"
    elif output>limits["output_bytes"]:stop="OUTPUT_CAP"
    elif rss_peak>limits["RSS_bytes"]:stop="WORKER_RSS_CAP"
    elif s and s["children"]:stop="UNEXPECTED_CHILD_PROCESS"
    if stop:os.killpg(proc.pid,signal.SIGKILL);break
    time.sleep(.05)
   code=proc.wait(timeout=5)
  after=resource.getrusage(resource.RUSAGE_CHILDREN)
  child_cpu=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime
  identity=None;terminal_error=None;result=None;verified_files=0
  try:
   need(sha(read_stable(protocol_path))==ph,"PROTOCOL_CHANGED")
   load_approved(protocol_path,"phase_B_fixed14")
   verify_manifest(c["source_manifest_pin"]);verify_manifest(c["input_manifest_pin"])
  except BaseException as e:identity={"type":type(e).__name__,"message":str(e)}
  try:
   result=unique_json(read_stable(out/"RESULT.json",cap=4*1024**2));need(type(result)is dict,"RESULT_OBJECT")
   need(result["protocol_sha256"]==ph and result["event_key"]==c["event_key"],"WORKER_IDENTITY")
   manifest=unique_json(read_stable(out/"MANIFEST.json"))
   expected={"MANIFEST.json"}
   for item in manifest["files"]:
    rel=Path(item["name"] if "name" in item else item["path"])
    need(not rel.is_absolute() and ".." not in rel.parts and str(rel) not in expected,"MANIFEST_PATH")
    raw=read_stable(out/rel,cap=4*1024**2)
    need(len(raw)==item["bytes"] and sha(raw)==item["sha256"],"TERMINAL_FILE_PIN")
    expected.add(str(rel));verified_files+=1
   need({str(x.relative_to(out)) for x in out.rglob("*") if x.is_file()}==expected,"TERMINAL_FILE_DOMAIN")
  except BaseException as e:terminal_error={"type":type(e).__name__,"message":str(e)}
  own=resource.getrusage(resource.RUSAGE_SELF);combined=own.ru_utime+own.ru_stime+child_cpu
  wall=time.monotonic()-PROCESS_START;output=sum(x.stat().st_size for x in root.rglob("*") if x.is_file())
  ok=code==0 and stop is None and identity is None and terminal_error is None and combined<=limits["CPU_seconds"] and wall<=limits["wall_seconds"] and output+32768<=limits["output_bytes"]
  if ok:
   co=result["counts"]
   ok=result["status"]=="FIXED14_PHASE_B_COMPLETE" and co["unique_artifacts_completed"]==14 and co["PRICE_pair_completed"]==6720 and co["ACT_tail_with_v2_completed"]==6720 and co["saved_capture_v2_completed"]==480 and co["new_fit_calls"]==co["gradient_updates"]==co["new_encoder_calls"]==co["scorer1_forward_calls"]==co["candidate_artifact_writes"]==co["native_owner_calls"]==0
   ok=ok and result["all_24_slots_retained"]==c["candidate_roster"] and result["six_original_factor_arrays_restored_word_equal"] is True
  terminal={"status":"COMPLETE" if ok else "INCOMPLETE_NO_AUTOMATIC_RETRY","event_key":c["event_key"],"protocol_sha256":ph,
   "exit_code":code,"stop_reason":stop,"identity_recheck_error":identity,"terminal_parse_or_binding_error":terminal_error,
   "CPU_seconds_combined_to_receipt_sample":combined,"owner_process_CPU_to_receipt_sample":own.ru_utime+own.ru_stime,
   "child_CPU_seconds_full_reaped":child_cpu,"wall_to_receipt_sample":wall,
   "timing_excludes_final_owner_receipt_manifest_and_exit":True,"worker_CPU_is_nested_not_additional":True,
   "worker_peak_RSS_observed_bytes":rss_peak,"worker_peak_RSS_wait_bytes":after.ru_maxrss*1024,
   "output_bytes_before_owner_receipt":output,"terminal_files_verified":verified_files,
   "counts":result.get("counts") if result else None,
   "if_no_complete_worker_terminal_scientific_cost_is_UNKNOWN_not_zero":True,
   "quality_or_production_admission":False,"automatic_retry":False}
  save(root/"OWNER_RESULT.json",terminal)
  files=[{"path":str(x.relative_to(root)),"bytes":x.stat().st_size,"sha256":sha(x.read_bytes())} for x in sorted(root.rglob("*")) if x.is_file()]
  save(root/"OWNER_MANIFEST.json",{"files":files,"self_excluded":True})
  need(sum(x.stat().st_size for x in root.rglob("*") if x.is_file())<=limits["output_bytes"],"FINAL_WHOLE_OUTPUT_CAP")
  print(json.dumps(terminal,sort_keys=True));return 0 if ok else 1
 except BaseException as e:
  if proc is not None and proc.poll() is None:os.killpg(proc.pid,signal.SIGKILL);proc.wait(timeout=5)
  save(root/"OWNER_EXCEPTION.json",{"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc(),
   "worker_dispatched":proc is not None,"automatic_retry":False,"unobserved_scientific_calls":"UNKNOWN"})
  raise
if __name__=="__main__":
 p=argparse.ArgumentParser();p.add_argument("--protocol",required=True);a=p.parse_args();raise SystemExit(main(a.protocol))
