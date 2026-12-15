"""Create-only fixed-commit compiler/source staging. No import of staged code or build."""
import time
START=time.monotonic()
import hashlib,json,os,re,resource,signal,stat,subprocess,sys
from pathlib import Path
PARENT=Path("/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery")
OWNER=PARENT/"wsp_branch_dag_dependencies_20261215_5177_v1"
KEY="wsp-branch-dependency-stage-20261215-5177-v1"
ENV_SHA="a704a1242efc0dddf949ed5a67f5c1b1461a99c85aae62d82be8a49bbbf1b8c5"
BUNDLE_SHA="2b080a890195e14bcaba4a7ba33a2cba3ed148fcf06007691219c51a3c6996ca"
PROTOCOL_SHA="c39c33ca21440f7cd611bd90efcbe3561831a04aec138ab167470a139168b9b2"
COMMIT="4eb5d1242f49745f5bceb2134e2db5f189952478"
TREE="6f45fc642d03dc3500229b86b32540424cc42929"
PYTHON="/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12"
PYTHON_SHA="869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"
child=None;claimed=False;calls=returned=0;history=[];failure=None;staged={};checked=0
def need(ok,msg):
 if not ok:raise ValueError(msg)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def syncdir(path):
 fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(fd)
 finally:os.close(fd)
def put(path,raw):
 with path.open("xb") as stream:
  need(stream.write(raw)==len(raw),"short write");stream.flush();os.fsync(stream.fileno())
 syncdir(path.parent)
 need(path.read_bytes()==raw,"write readback")
 return {"bytes":len(raw),"sha256":sha(raw)}
def save(path,obj):return put(path,(json.dumps(obj,sort_keys=True,indent=2,allow_nan=False)+"\n").encode())
def bound(path,maximum):
 st=path.lstat();need(stat.S_ISREG(st.st_mode) and not path.is_symlink() and st.st_size<=maximum,"bounded regular file")
 data=path.read_bytes();need(len(data)==st.st_size,"stable file size");return data
def free(minimum=268435456):
 st=os.statvfs(PARENT);n=st.f_bavail*st.f_frsize;need(n>=minimum,"fixed free-space admission");return n
def task_allocated():
 total=0;count=0
 for base,dirs,files in os.walk(OWNER,followlinks=False):
  for name in dirs+files:
   st=(Path(base)/name).lstat();need(not stat.S_ISLNK(st.st_mode),"task symlink");total+=st.st_blocks*512;count+=1
   need(count<=12000 and total<=201326592,"observed task disk/entry budget")
 return total
def deadline(*_):raise TimeoutError("165s original staging wall deadline")
def stop():
 if child is None or child.poll() is not None:return
 try:os.killpg(child.pid,signal.SIGTERM)
 except ProcessLookupError:pass
 try:child.wait(timeout=2)
 except subprocess.TimeoutExpired:
  try:os.killpg(child.pid,signal.SIGKILL)
  except ProcessLookupError:pass
  child.wait(timeout=2)
def git(args,read_limit=2097152):
 global child,calls,returned
 need(time.monotonic()-START<155,"original Git admission deadline")
 free();calls+=1;index=calls
 command=["git","-c","core.hooksPath=/dev/null","-c","core.autocrlf=false","-c","fetch.fsckObjects=true"]+args
 save(OWNER/("GIT_INTENT_%02d.json"%index),{"argv":command,"attempt_upper_bound":calls,"returned":returned,"no_retry":True})
 out_path=OWNER/("git_%02d.stdout"%index);err_path=OWNER/("git_%02d.stderr"%index)
 with out_path.open("xb") as stdout,err_path.open("xb") as stderr:
  child=subprocess.Popen(command,cwd=OWNER,env=ENV,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,start_new_session=True,close_fds=True)
  while child.poll() is None:
   need(time.monotonic()-START<155,"original Git deadline");free()
   time.sleep(.2)
  code=child.wait();returned+=1
  stdout.flush();os.fsync(stdout.fileno());stderr.flush();os.fsync(stderr.fileno())
 syncdir(OWNER)
 output=bound(out_path,read_limit);error=bound(err_path,2097152)
 row={"index":index,"returncode":code,"stdout":{"bytes":len(output),"sha256":sha(output)},"stderr":{"bytes":len(error),"sha256":sha(error)}}
 history.append(row);save(OWNER/("GIT_RETURN_%02d.json"%index),row)
 need(code==0,"fixed Git operation failed; inspect retained bounded logs")
 task_allocated();free();return output
try:
 need(len(sys.argv)==2 and re.fullmatch("[0-9a-f]{40}",sys.argv[1]),"publication commit")
 signal.signal(signal.SIGALRM,deadline);signal.setitimer(signal.ITIMER_REAL,max(.001,165-(time.monotonic()-START)))
 resource.setrlimit(resource.RLIMIT_AS,(2147483648,)*2)
 resource.setrlimit(resource.RLIMIT_CPU,(120,)*2)
 resource.setrlimit(resource.RLIMIT_FSIZE,(134217728,)*2)
 os.sched_setaffinity(0,{min(os.sched_getaffinity(0))});os.umask(0o077)
 need(sys.version_info[:2]==(3,12) and Path(sys.executable).resolve()==Path(PYTHON).resolve(),"fixed Python")
 need(sha(bound(Path(PYTHON),33554432))==PYTHON_SHA,"Python image")
 raw=sys.stdin.buffer.read(786433);need(len(raw)<=786432 and sha(raw)==ENV_SHA,"frozen staging input")
 cfg=json.loads(raw);need(cfg["schema"]=="wsp-branch-dependency-stage-envelope-v1" and cfg["owner"]==str(OWNER) and cfg["key"]==KEY,"fixed staging identity")
 need(cfg["compiler_commit"]==COMMIT and cfg["compiler_tree"]==TREE and cfg["git_url"]=="https://github.com/TrillionniumFoundation/Hepta.git","fixed Git source")
 rows=cfg["compiler_files"];need(len(rows)==3168 and sum(x[3] for x in rows)==82785539 and all(x[1]=="100644" for x in rows),"complete admitted compiler tree")
 need(len({x[0] for x in rows})==3168,"unique compiler files")
 for name,mode,oid,size in rows:
  p=Path(name);need(not p.is_absolute() and ".." not in p.parts and re.fullmatch("[0-9a-f]{40}",oid) and 0<=size<=8388608,"bounded Git row")
 bundle_raw=cfg["source_bundle_raw"].encode();need(sha(bundle_raw)==BUNDLE_SHA==cfg["source_bundle_sha256"],"18 source bundle")
 bundle=json.loads(bundle_raw);members={}
 for f in bundle["files"]:
  p=Path(f["path"]);need(not p.is_absolute() and ".." not in p.parts and f["path"] not in members,"source path")
  b=f["content"].encode();need(len(b)==f["bytes"] and sha(b)==f["sha256"],"source word identity");members[f["path"]]=b
 need(len(members)==18,"14 plus 4 exact source count")
 prefix="examples/wsp_ndu_q32_branch_dag/"
 pr=members[prefix+"SOURCE_PROTOCOL.json"];need(sha(pr)==PROTOCOL_SHA,"frozen scientific protocol")
 protocol=json.loads(pr)
 expected={prefix+k for k in protocol["source_sha256"]}|{prefix+"SOURCE_SEAL.json",prefix+"SOURCE_PROTOCOL.json"}|{"examples/"+k for k in protocol["support_sha256"]}
 need(set(members)==expected,"exact member set")
 for name,want in protocol["source_sha256"].items():need(sha(members[prefix+name])==want,"science member pin")
 for name,want in protocol["support_sha256"].items():need(sha(members["examples/"+name])==want,"support pin")
 need(PARENT.resolve(strict=True)==PARENT,"fixed regular parent")
 free_before=free(469762048)
 OWNER.mkdir(mode=0o700,exist_ok=False);claimed=True;syncdir(OWNER);syncdir(PARENT)
 save(OWNER/"CLAIM.json",{"key":KEY,"publication_commit":sys.argv[1],"envelope_sha256":ENV_SHA,"compiler_commit":COMMIT,"compiler_tree":TREE,"builds":0,"native":0,"no_retry":True})
 put(OWNER/"ENVELOPE.json",raw)
 ENV=dict(os.environ);ENV.update({"GIT_TERMINAL_PROMPT":"0","GOMEMLIMIT":"256MiB","PYTHONDONTWRITEBYTECODE":"1"})
 checkout=OWNER/"Hepta"
 git(["-c","init.templateDir=","init","--quiet",str(checkout)])
 git(["-C",str(checkout),"remote","add","origin",cfg["git_url"]])
 git(["-C",str(checkout),"fetch","--quiet","--no-tags","--depth=1","origin",COMMIT])
 git(["-C",str(checkout),"checkout","--quiet","--detach",COMMIT])
 need(git(["-C",str(checkout),"rev-parse","HEAD"]).decode().strip()==COMMIT,"checked out exact commit")
 need(git(["-C",str(checkout),"rev-parse","HEAD^{tree}"]).decode().strip()==TREE,"exact root tree")
 actual=[]
 for record in git(["-C",str(checkout),"ls-tree","-r","-l","-z","HEAD"]).split(b"\0"):
  if not record:continue
  meta,path=record.split(b"\t",1);mode,typ,oid,size=meta.split()
  need(typ==b"blob","no Git links or non-blob leaf")
  actual.append([path.decode(),mode.decode(),oid.decode(),int(size)])
 need(sorted(actual)==sorted(rows),"complete compiler path/mode/blob/size set")
 for name,mode,oid,size in rows:
  value=bound(checkout/name,8388608);need(len(value)==size,"compiler exact size")
  need(hashlib.sha1(b"blob "+str(size).encode()+b"\0"+value).hexdigest()==oid,"compiler raw worktree Git blob identity")
  checked+=1
  if checked%128==0:free();need(time.monotonic()-START<160,"compiler hashing deadline")
 for name,want in protocol["compiler_source_sha256"].items():need(sha(bound(checkout/name,262144))==want,"compiler SHA256 anchor")
 need(not git(["-C",str(checkout),"status","--porcelain","--untracked-files=all","--","hepta","tools","docs","pyproject.toml"]),"clean compiler build scope")
 runtime=OWNER/"runtime";runtime.mkdir(mode=0o700);syncdir(OWNER)
 directories=set()
 for name in members:
  p=Path(name).parent
  while str(p)!=".":directories.add(str(p));p=p.parent
 for name in sorted(directories,key=lambda x:(len(Path(x).parts),x)):
  (runtime/name).mkdir(mode=0o700,exist_ok=False);syncdir(runtime/name);syncdir((runtime/name).parent)
 for name,value in sorted(members.items()):staged[name]=put(runtime/name,value)
 allocated=task_allocated();free_after=free()
 need(time.monotonic()-START<165,"final staging deadline")
except BaseException as exc:
 failure={"type":type(exc).__name__,"message":str(exc)[:4096]}
finally:
 signal.setitimer(signal.ITIMER_REAL,0)
 try:stop()
 except BaseException as exc:failure=failure or {"type":type(exc).__name__,"message":"owned Git cleanup: "+str(exc)[:2048]}
result={"schema":"wsp-branch-dependency-stage-result-v1","status":"STAGED_EXACT_NOT_BUILT" if failure is None else "FAILURE_RETAINED","key":KEY,"publication_commit":sys.argv[1] if len(sys.argv)>1 else None,"owner":str(OWNER),"claimed":claimed,"envelope_sha256":ENV_SHA,"source_protocol_sha256":PROTOCOL_SHA,"compiler_commit":COMMIT,"compiler_tree":TREE,"compiler_path":str(OWNER/"Hepta"),"runtime_source_root":str(OWNER/"runtime"),"raw_compiler_blobs_checked":checked,"Git_attempts":calls,"Git_returns":returned,"Git_log_identities":history,"staged_members":staged,"failure":failure,"wall_seconds":time.monotonic()-START,"cpu_affinity":sorted(os.sched_getaffinity(0)),"address_space_bytes":2147483648,"GOMEMLIMIT_soft_only":"256MiB","source_imports":0,"builds":0,"native":0,"DP":0,"checkpoint_reads":0,"models":0,"qualification":0,"no_retry":True,"disk_limit_scope":"free-space checks and observed allocation gate, not a filesystem quota"}
if failure is None:result.update({"free_before":free_before,"free_after":free_after,"observed_allocated_bytes":allocated})
if claimed:
 try:
  identity=save(OWNER/"STAGING_RESULT.json",result)
  print(json.dumps({"event":"STAGING_RESULT","path":str(OWNER/"STAGING_RESULT.json"),"identity":identity,"status":result["status"]},sort_keys=True),flush=True)
 except BaseException as exc:
  result["status"]="FINALIZATION_FAILURE_RETAINED";result["finalization_error"]=str(exc)[:2048]
print(json.dumps(result,sort_keys=True,allow_nan=False),flush=True)
raise SystemExit(0 if result["status"]=="STAGED_EXACT_NOT_BUILT" else 1)
