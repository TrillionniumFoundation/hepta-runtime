import hashlib,json,os,pathlib,resource,signal,subprocess,time
BASE=pathlib.Path("/home/qian-qi/wsp_diagnosis_ninecase_git_archive_publish_20261214_5177_v2")
repo=BASE/"objects.git";out=BASE/"push_resume_v1";remote="https://github.com/TrillionniumFoundation/hepta-runtime.git"
branch="research/wsp-hia-dual-solve-20261213-5177";parent="98763302da61e5a406ddb546dfc87ca7eb611b5b";commit="8f53210f32e5109ce3b66a1eb49ccefeb6af1bf0";tree="f656bee949cd87c51f01749e110c300c827b4845"
resource.setrlimit(resource.RLIMIT_AS,(2147483648,2147483648));resource.setrlimit(resource.RLIMIT_CPU,(60,60));resource.setrlimit(resource.RLIMIT_FSIZE,(67108864,67108864));os.sched_setaffinity(0,{min(os.sched_getaffinity(0))});os.umask(0o077)
assert BASE.resolve()==BASE and repo.resolve()==repo
old=json.loads((BASE/"RESULT.json").read_text());assert old["status"]=="PUBLISH_FAILED_OR_UNKNOWN_RECONCILE_REF" and old["intent"]["commit"]==commit and old["intent"]["parent"]==parent and old["intent"]["tree"]==tree
assert "failed to reserve page summary memory" in old["failure"]["message"]
v=os.statvfs(BASE);assert v.f_bavail*v.f_frsize>=268435456
out.mkdir(mode=0o700,exist_ok=False);started=time.monotonic();calls=[]
env=dict(os.environ,GIT_TERMINAL_PROMPT="0",GCM_INTERACTIVE="Never",GIT_NO_LAZY_FETCH="1",GOMAXPROCS="1",GOMEMLIMIT="268435456")
def save(name,value):
 raw=(json.dumps(value,sort_keys=True,indent=2)+"\n").encode()
 with (out/name).open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
 fd=os.open(out,os.O_RDONLY|os.O_DIRECTORY);os.fsync(fd);os.close(fd)
def run(args):
 remaining=90-(time.monotonic()-started)
 if remaining<=0:raise TimeoutError("fixed publication wall limit")
 p=subprocess.Popen(["git","-C",str(repo),"-c","pack.threads=1"]+args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,start_new_session=True)
 try:a,b=p.communicate(timeout=min(60,remaining))
 except subprocess.TimeoutExpired:
  os.killpg(p.pid,signal.SIGKILL);a,b=p.communicate(timeout=3);raise TimeoutError("Git operation timed out; reconcile exact existing commit")
 calls.append({"operation":args[0],"returncode":p.returncode,"stderr":b.decode(errors="replace")[-4000:]})
 if p.returncode:raise RuntimeError(b.decode(errors="replace")[-4000:])
 return a.decode().strip()
failure=None
try:
 save("REQUEST.json",{"parent":parent,"commit":commit,"tree":tree,"scope":"publish exact retained existing commit; no rebuild or new blobs","previous_terminal_failed":True,"previous_remote_ref_checked_unchanged":True,"address_space_bytes":2147483648,"Go_soft_heap_budget_bytes":268435456,"force":False,"automatic_retry":False})
 header=run(["cat-file","-p",commit]).split("\n\n",1)[0]
 assert "tree "+tree in header.splitlines() and "parent "+parent in header.splitlines()
 for a in old["intent"]["archives"]:
  row=run(["ls-tree",commit,"--",a["path"]])
  assert row.split()[2]==a["git_blob_sha1"] and row.split("\t",1)[1]==a["path"]
 assert run(["ls-remote","--exit-code","--refs",remote,"refs/heads/"+branch]).split()[0]==parent
 save("PUSH_INTENT.json",{"parent":parent,"commit":commit,"force":False})
 run(["push","--no-force","--no-thin","--porcelain",remote,commit+":refs/heads/"+branch])
 observed=run(["ls-remote","--exit-code","--refs",remote,"refs/heads/"+branch]).split()[0]
 assert observed==commit
 result={"status":"PUSHED_AND_REF_READBACK_MATCHED","commit":commit,"tree":tree,"parent":parent,"calls":calls,"wall_seconds":time.monotonic()-started}
except BaseException as error:
 failure={"type":type(error).__name__,"message":str(error)}
 result={"status":"FAILED_OR_UNKNOWN_RECONCILE_EXACT_REF","commit":commit,"tree":tree,"parent":parent,"failure":failure,"calls":calls,"wall_seconds":time.monotonic()-started,"automatic_retry":False}
save("RESULT.json",result);print(json.dumps(result,sort_keys=True),flush=True)
raise SystemExit(0 if failure is None else 1)
