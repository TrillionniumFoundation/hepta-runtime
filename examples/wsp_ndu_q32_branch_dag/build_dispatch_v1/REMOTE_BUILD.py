"""Single frozen HIA build after separately bound dependency staging; no qualification."""
import time
START=time.monotonic()
import hashlib,json,os,re,resource,signal,stat,subprocess,sys
from pathlib import Path
BASE=Path("/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/wsp_branch_dag_dependencies_20261215_5177_v1")
TRANSPORT=BASE/"native_build_transport_v1"
OUT=BASE/"native_build_v1"
SOURCE=BASE/"runtime/examples/wsp_ndu_q32_branch_dag"
COMPILER=BASE/"Hepta"
PYTHON="/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12"
PYTHON_SHA="869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"
PROTOCOL_SHA="c39c33ca21440f7cd611bd90efcbe3561831a04aec138ab167470a139168b9b2"
COMMIT="4eb5d1242f49745f5bceb2134e2db5f189952478"
TREE="6f45fc642d03dc3500229b86b32540424cc42929"
child=None;claimed=False;intent=started=0;failure=None;logs=[]
def need(ok,msg):
 if not ok:raise ValueError(msg)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def bound(path,cap):
 st=path.lstat();need(stat.S_ISREG(st.st_mode) and not path.is_symlink() and st.st_size<=cap,"bounded regular file")
 b=path.read_bytes();need(len(b)==st.st_size,"stable size");return b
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
def free():
 st=os.statvfs(BASE);n=st.f_bavail*st.f_frsize;need(n>=268435456,"256MiB free-space admission");return n
def alarm(*_):raise TimeoutError("fixed 165s build transport deadline")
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
 need(len(sys.argv)==3 and re.fullmatch("[0-9a-f]{40}",sys.argv[1]) and re.fullmatch("[0-9a-f]{64}",sys.argv[2]),"published commit and actual staging receipt SHA")
 signal.signal(signal.SIGALRM,alarm);signal.setitimer(signal.ITIMER_REAL,max(.001,165-(time.monotonic()-START)))
 resource.setrlimit(resource.RLIMIT_AS,(1073741824,)*2)
 resource.setrlimit(resource.RLIMIT_CPU,(120,)*2)
 resource.setrlimit(resource.RLIMIT_FSIZE,(16777216,)*2)
 os.sched_setaffinity(0,{min(os.sched_getaffinity(0))});os.umask(0o077)
 need(Path(sys.executable).resolve()==Path(PYTHON).resolve() and sys.version_info[:2]==(3,12),"bound Python path/version")
 need(sha(bound(Path(PYTHON),33554432))==PYTHON_SHA,"bound Python image")
 need(BASE.resolve(strict=True)==BASE and COMPILER.resolve(strict=True)==COMPILER,"regular exact dependency paths")
 stage_raw=bound(BASE/"STAGING_RESULT.json",262144);need(sha(stage_raw)==sys.argv[2],"actual stage receipt")
 stage=json.loads(stage_raw)
 need(stage["status"]=="STAGED_EXACT_NOT_BUILT" and stage["compiler_commit"]==COMMIT and stage["compiler_tree"]==TREE and stage["source_protocol_sha256"]==PROTOCOL_SHA and stage["raw_compiler_blobs_checked"]==3168,"complete exact stage binding")
 need(stage["compiler_path"]==str(COMPILER) and stage["runtime_source_root"]==str(BASE/"runtime") and len(stage["staged_members"])==18,"stage path/member extent")
 need(all(stage[k]==0 for k in ("source_imports","builds","native","DP","checkpoint_reads","models","qualification")),"stage numerical zero counters")
 for name,record in stage["staged_members"].items():
  path=BASE/"runtime"/name;need(path.resolve(strict=True).is_relative_to(BASE/"runtime"),"stage member scope")
  raw=bound(path,262144);need(len(raw)==record["bytes"] and sha(raw)==record["sha256"],"exact staged member")
 need(sha(bound(SOURCE/"SOURCE_PROTOCOL.json",262144))==PROTOCOL_SHA,"frozen source protocol")
 need(not OUT.exists(),"fixed build output must be absent")
 free_before=free()
 TRANSPORT.mkdir(mode=0o700,exist_ok=False);claimed=True;syncdir(TRANSPORT);syncdir(BASE)
 save(TRANSPORT/"CLAIM.json",{"publication_commit":sys.argv[1],"stage_receipt_sha256":sys.argv[2],"source_protocol_sha256":PROTOCOL_SHA,"compiler_commit":COMMIT,"build_out":str(OUT),"one_build_max":1,"native":0,"qualification":0,"no_retry":True})
 argv=[PYTHON,"-I","-S","-B",str(SOURCE/"build.py"),str(COMPILER),"--out",str(OUT),"--source-protocol",str(SOURCE/"SOURCE_PROTOCOL.json"),"--protocol-sha256",PROTOCOL_SHA]
 need(time.monotonic()-START<160,"original child admission deadline")
 intent=1
 save(TRANSPORT/"CHILD_INTENT.json",{"argv":argv,"child_launch_attempt_upper_bound":1,"build_api_possible_upper_bound":1,"native_calls":0,"qualification":0,"original_remote_wall_seconds":165,"child_absolute_deadline_since_start":160})
 for name in ("stdout.log","stderr.log"):logs.append((TRANSPORT/name).open("xb"))
 env=dict(os.environ);env.update({"PYTHONDONTWRITEBYTECODE":"1","OMP_NUM_THREADS":"1","OPENBLAS_NUM_THREADS":"1","MKL_NUM_THREADS":"1"})
 child=subprocess.Popen(argv,cwd=SOURCE,env=env,stdin=subprocess.DEVNULL,stdout=logs[0],stderr=logs[1],start_new_session=True,close_fds=True)
 started=1
 save(TRANSPORT/"CHILD_STARTED.json",{"pid":child.pid,"started":1,"affinity":sorted(os.sched_getaffinity(0)),"inherited_RLIMIT_AS":list(resource.getrlimit(resource.RLIMIT_AS)),"inherited_RLIMIT_CPU":list(resource.getrlimit(resource.RLIMIT_CPU))})
 code=child.wait(timeout=max(.001,160-(time.monotonic()-START)))
 need(code==0,"frozen build child nonzero")
 binding_raw=bound(OUT/"BUILD_BINDING.json",262144);binding=json.loads(binding_raw)
 need(binding["source_protocol_sha256"]==PROTOCOL_SHA and binding["qualification_started"] is False and binding["native_calls"]==0,"build binding scope")
 need(set(binding["files"])=={"q32_branch_dag.hepta","q32_branch_dag.so","BUILD.json"},"exact output binding")
 for name,record in binding["files"].items():
  raw=bound(OUT/name,16777216);need(len(raw)==record["bytes"] and sha(raw)==record["sha256"],"compiled output identity")
 build=json.loads(bound(OUT/"BUILD.json",16777216))
 need(build["compiler_commit"]==COMMIT and build["build_api_call_intents"]==1 and build["build_api_calls_returned"]==1 and build["native_calls"]==0,"one build API receipt")
 for name,record in stage["staged_members"].items():need(sha(bound(BASE/"runtime"/name,262144))==record["sha256"],"staged source unchanged")
 need(time.monotonic()-START<165,"final build acceptance deadline")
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
result={"schema":"wsp-branch-native-build-transport-result-v1","status":"BUILD_COMPLETE_NOT_QUALIFIED" if failure is None else "FAILURE_RETAINED","publication_commit":sys.argv[1] if len(sys.argv)>1 else None,"actual_stage_receipt_sha256":sys.argv[2] if len(sys.argv)>2 else None,"source_protocol_sha256":PROTOCOL_SHA,"transport_path":str(TRANSPORT),"build_out":str(OUT),"claimed":claimed,"child_launch_attempt_upper_bound":intent,"child_started":started,"child_returncode":child.returncode if child is not None else None,"build_api_possible_upper_bound":intent,"failure":failure,"wall_seconds":time.monotonic()-START,"native_calls":0,"reference_dp_calls":0,"model_calls":0,"solver_calls":0,"checkpoint_reads":0,"qualification":0,"no_retry":True,"resource_scope":"ROG child:1 CPU affinity,1GiB address-space,120s CPU; per-process, no cgroup aggregate claim"}
if failure is None:result["build_binding"]={"path":str(OUT/"BUILD_BINDING.json"),"bytes":len(binding_raw),"sha256":sha(binding_raw),"entry":binding["entry"],"native_image_sha256":binding["native_image_sha256"]}
if claimed:
 try:save(TRANSPORT/"TRANSPORT_RESULT.json",result)
 except BaseException as exc:
  result["status"]="FINALIZATION_FAILURE_RETAINED";result["finalization_error"]=str(exc)[:2048]
print(json.dumps(result,sort_keys=True,allow_nan=False),flush=True)
raise SystemExit(0 if result["status"]=="BUILD_COMPLETE_NOT_QUALIFIED" else 1)
