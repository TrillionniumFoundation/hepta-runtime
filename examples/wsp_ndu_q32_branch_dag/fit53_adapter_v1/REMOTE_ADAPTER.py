"""Existing Mac-to-rog-ts bounded pattern, adapted to one retained-graph run."""
import time
START=time.monotonic()
import hashlib,json,os,re,resource,signal,stat,subprocess,sys
from pathlib import Path
BASE=Path("/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/wsp_fit53_q32_retained_adapter_20261215_5177_v1")
TRANSPORT=BASE/"transport_v1"
OUT=BASE/"attempt_v1"
SOURCE=BASE/"source"
PYTHON="/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12"
PYTHON_SHA="869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"
KEY="wsp-fit53-q32-retained-graphs-20261215-5177-v1"
child=None;claimed=False;intent=started=0;failure=None;logs=[];complete=None
def need(ok,msg):
 if not ok:raise ValueError(msg)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def bound(path,cap):
 st=path.lstat();need(stat.S_ISREG(st.st_mode) and not path.is_symlink() and st.st_size<=cap,"bounded regular file")
 b=path.read_bytes();again=path.stat()
 need((st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)==(again.st_dev,again.st_ino,again.st_size,again.st_mtime_ns,again.st_ctime_ns),"stable file identity")
 need(len(b)==st.st_size,"stable size");return b
def syncdir(path):
 fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(fd)
 finally:os.close(fd)
def save(path,obj):
 raw=(json.dumps(obj,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
 with path.open("xb") as stream:
  need(stream.write(raw)==len(raw),"short write");stream.flush();os.fsync(stream.fileno())
 syncdir(path.parent);need(path.read_bytes()==raw,"receipt readback")
 return {"bytes":len(raw),"sha256":sha(raw)}
def alarm(*_):raise TimeoutError("fixed 80s adapter transport acceptance deadline")
def stop():
 if child is None or child.poll() is not None:return
 try:os.killpg(child.pid,signal.SIGTERM)
 except ProcessLookupError:pass
 try:child.wait(timeout=2)
 except subprocess.TimeoutExpired:
  try:os.killpg(child.pid,signal.SIGKILL)
  except ProcessLookupError:pass
  child.wait(timeout=2)
try:
 need(len(sys.argv)==3 and re.fullmatch("[0-9a-f]{40}",sys.argv[1]) and re.fullmatch("[0-9a-f]{64}",sys.argv[2]),"published commit and final protocol SHA")
 signal.signal(signal.SIGALRM,alarm);signal.setitimer(signal.ITIMER_REAL,max(.001,80-(time.monotonic()-START)))
 resource.setrlimit(resource.RLIMIT_AS,(268435456,)*2)
 resource.setrlimit(resource.RLIMIT_CPU,(60,)*2)
 resource.setrlimit(resource.RLIMIT_FSIZE,(8388608,)*2)
 os.sched_setaffinity(0,{min(os.sched_getaffinity(0))});os.umask(0o077)
 need(Path(sys.executable).resolve()==Path(PYTHON).resolve() and sys.version_info[:2]==(3,12),"bound Python path/version")
 need(sha(bound(Path(PYTHON),33554432))==PYTHON_SHA,"bound Python image")
 need(BASE.resolve(strict=True)==BASE and SOURCE.resolve(strict=True)==SOURCE,"fixed regular adapter source paths")
 protocol_raw=bound(SOURCE/"PROTOCOL_FROZEN.json",262144)
 need(sha(protocol_raw)==sys.argv[2],"frozen final protocol")
 protocol=json.loads(protocol_raw)
 need(protocol["status"]=="FROZEN_ROOT_BOUND_READY_FOR_SEPARATE_GO"
      and protocol["attempt_key"]==KEY and protocol["attempt_directory"]==str(OUT)
      and protocol["kernel"]["qualification"]["status"]=="ROOT_BOUND_ACTUAL_COMPLETE","fixed ready adapter scope")
 need(protocol["limits"]=={"attempts":1,"cpu_affinity_count":1,"address_space_bytes":268435456,"science_seconds":60,
      "outer_seconds":90,"minimum_free_bytes":268435456,"retained_output_bytes":8388608,
      "per_GRAPH_or_VALUES_uncompressed_bytes":8388608,"rational_numerator_or_denominator_bits":16384,
      "limit_increase_on_failure":False},"original adapter limits")
 for name,record in protocol["source_files"].items():
  need(Path(name).name==name,"flat source")
  raw=bound(SOURCE/name,1048576);need(len(raw)==record["bytes"] and sha(raw)==record["sha256"],"exact staged adapter member")
 need(not OUT.exists(),"fixed scientific attempt must be absent")
 fs=os.statvfs(BASE);free_before=fs.f_bavail*fs.f_frsize
 need(free_before>=268435456,"256MiB free-space admission")
 TRANSPORT.mkdir(mode=0o700,exist_ok=False);claimed=True;syncdir(TRANSPORT);syncdir(BASE)
 save(TRANSPORT/"CLAIM.json",{"publication_commit":sys.argv[1],"protocol_sha256":sys.argv[2],
      "attempt_key":KEY,"science_out":str(OUT),"possible_native_calls_after_child_intent":20,
      "new_reference_DP":0,"build":0,"qualification":0,"no_retry":True,"free_bytes_before":free_before})
 argv=[PYTHON,"-I","-S","-B",str(SOURCE/"run_adapter.py"),"--protocol",str(SOURCE/"PROTOCOL_FROZEN.json"),
       "--protocol-sha256",sys.argv[2],"--publication-commit",sys.argv[1]]
 need(time.monotonic()-START<75,"original child admission deadline")
 intent=1
 save(TRANSPORT/"CHILD_INTENT.json",{"argv":argv,"child_launch_attempt_upper_bound":1,
      "native_call_possible_upper_bound":20,"new_reference_DP":0,"original_remote_acceptance_seconds":80,
      "child_wait_seconds":60,"child_absolute_limit_since_remote_start":75})
 for name in ("stdout.log","stderr.log"):logs.append((TRANSPORT/name).open("xb"))
 env=dict(os.environ);env.update({"PYTHONDONTWRITEBYTECODE":"1","OMP_NUM_THREADS":"1","OPENBLAS_NUM_THREADS":"1","MKL_NUM_THREADS":"1"})
 child=subprocess.Popen(argv,cwd=SOURCE,env=env,stdin=subprocess.DEVNULL,stdout=logs[0],stderr=logs[1],
                        start_new_session=True,close_fds=True)
 started=1
 save(TRANSPORT/"CHILD_STARTED.json",{"pid":child.pid,"started":1,"affinity":sorted(os.sched_getaffinity(0)),
      "inherited_RLIMIT_AS":list(resource.getrlimit(resource.RLIMIT_AS)),"inherited_RLIMIT_CPU":list(resource.getrlimit(resource.RLIMIT_CPU))})
 code=child.wait(timeout=max(.001,min(60,75-(time.monotonic()-START))))
 need(code==0 and not (OUT/"public/FAILURE.json").exists(),"adapter child zero and no failure")
 cr=bound(OUT/"public/COMPLETE.json",262144);complete=json.loads(cr)
 need(complete["status"]=="MEASUREMENT_COMPLETE" and complete["protocol_sha256"]==sys.argv[2],"complete adapter receipt")
 for name,record in [("RESULTS.json",complete["result"]),("MANIFEST.json",complete["manifest"])]:
  raw=bound(OUT/"public"/name,8388608)
  need(len(raw)==record["bytes"] and sha(raw)==record["sha256"],"completed result/manifest identity")
 manifest=json.loads(bound(OUT/"public/MANIFEST.json",8388608))
 for name,record in manifest["files"].items():
  need(name.startswith(("public/","private/")) and ".." not in Path(name).parts,"retained evidence member path")
  raw=bound(OUT/name,8388608);need(len(raw)==record["bytes"] and sha(raw)==record["sha256"],"completed retained evidence identity")
 result=json.loads(bound(OUT/"public/RESULTS.json",8388608))
 need(result["native_DAG_passes"]==20 and result["actual_counters"]==complete["counts"]
      and result["actual_counters"]["native_calls_returned"]==20
      and result["actual_counters"]["cached_values_compared"]==8032
      and result["new_Python_or_Fraction_or_F64_reference_DP_calls"]==0,"complete scientific counts")
 for name,record in protocol["source_files"].items():
  need(sha(bound(SOURCE/name,1048576))==record["sha256"],"adapter source unchanged")
 need(time.monotonic()-START<80,"final transport acceptance deadline")
except BaseException as exc:failure={"type":type(exc).__name__,"message":str(exc)[:4096]}
finally:
 signal.setitimer(signal.ITIMER_REAL,0)
 try:stop()
 except BaseException as exc:failure=failure or {"type":type(exc).__name__,"message":"owned child cleanup: "+str(exc)[:2048]}
 for stream in logs:
  try:stream.flush();os.fsync(stream.fileno());stream.close()
  except BaseException as exc:failure=failure or {"type":type(exc).__name__,"message":str(exc)[:2048]}
 if claimed:
  try:syncdir(TRANSPORT)
  except BaseException as exc:failure=failure or {"type":type(exc).__name__,"message":str(exc)[:2048]}
receipt={"schema":"wsp-fit53-q32-adapter-transport-result-v1","status":"MEASUREMENT_COMPLETE" if failure is None else "FAILURE_RETAINED",
 "publication_commit":sys.argv[1] if len(sys.argv)>1 else None,"protocol_sha256":sys.argv[2] if len(sys.argv)>2 else None,
 "attempt_key":KEY,"transport_path":str(TRANSPORT),"science_out":str(OUT),"claimed":claimed,
 "child_launch_attempt_upper_bound":intent,"child_started":started,"child_returncode":child.returncode if child else None,
 "possible_native_call_upper_bound":20*intent,"actual_complete_counts":complete.get("counts") if complete else None,
 "failure":failure,"wall_seconds":time.monotonic()-START,"new_reference_DP":0,"new_models":0,
 "new_solver":0,"new_checkpoint_decodes":0,"build":0,"qualification":0,"no_retry":True,
 "resource_scope":"ROG child 1 CPU affinity/256MiB AS/60s CPU; per-process, no aggregate cgroup claim",
 "deadline_scope":"80s main acceptance timer; final cleanup/receipt IO follows it; Mac SSH wait85/H90",
 "global_process_quiescence_claim":False}
if claimed:
 try:save(TRANSPORT/"TRANSPORT_RESULT.json",receipt)
 except BaseException as exc:receipt["status"]="FINALIZATION_FAILURE_RETAINED";receipt["finalization_error"]=str(exc)[:2048]
print(json.dumps(receipt,sort_keys=True,allow_nan=False),flush=True)
raise SystemExit(0 if receipt["status"]=="MEASUREMENT_COMPLETE" else 1)
