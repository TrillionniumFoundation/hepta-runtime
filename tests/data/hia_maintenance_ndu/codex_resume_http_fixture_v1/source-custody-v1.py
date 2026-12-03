import concurrent.futures,fcntl,hashlib,importlib.util,json,os,pathlib,stat,sys,time,traceback
os.umask(0o077)
base=pathlib.Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1")
prepared=base/"stage7c-resume-http-only-v3";source=prepared/"source"
out=base/"stage7c-http-only-source-custody-v1";out.mkdir(mode=0o700)
report={"schema":"hepta.runtime.codex-http-only-resume-source-custody.v1","status":"HOLD","original_preparation_status":"HOLD","original_preparation_rewritten":False,"model_requests":0,"input_token_count_requests":0,"tests_executed":0,"original_nextest_seconds":60,"original_full_gate_seconds":1800,"cleanup_seconds":3,"calls":[]}
started=time.monotonic_ns();locks=[]
def sha(b):return hashlib.sha256(b).hexdigest()
def need(c,m):
 if not c:raise ValueError(m)
def save():
 report["elapsed_ns"]=time.monotonic_ns()-started;(out/"REPORT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+chr(10))
env={k:v for k,v in os.environ.items() if k in {"HOME","USER","LOGNAME","LANG","LC_ALL","LC_CTYPE","TMPDIR","TERM","XDG_CACHE_HOME","RUSTUP_HOME","CARGO_HOME"}}
env.update(PATH="/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/public-build-tools-v1/uv-prefix/bin:/home/qian-qi/.cargo/bin:/home/qian-qi/.local/bin:/usr/local/bin:/usr/bin:/bin",GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL="/dev/null",GIT_TERMINAL_PROMPT="0",GIT_NO_REPLACE_OBJECTS="1",CARGO_TARGET_DIR=str(base/"cargo-target"),CARGO_BUILD_JOBS="8",PYTHONDONTWRITEBYTECODE="1",RUST_BACKTRACE="0",CARGO_INCREMENTAL="0")
def call(name,argv,stdin=b"",timeout=120):
 r,o,e=owned.run_owned(argv,cwd=source,stdin=stdin,output=out/name,timeout_s=timeout,cleanup_s=3,memory_bytes=16<<30,maximum_output=4<<30,env=env)
 report["calls"].append({"name":name,"receipt":r});save()
 need(r["status"]=="RETURNED" and r["returncode"]==0 and r["termination_confirmed"],"custody command failed: "+name)
 return o,e
try:
 for name in ("stage7b-namespace-build.lock","resume-diagnostic-v1.lock"):
  f=(base/name).open("a+b");fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB);locks.append(f)
 owner=base/"stage7b-namespace-controls-v2/observer-tools/hia_maintenance_adapter.py"
 need(sha(owner.read_bytes())=="6ad95dc192748a0fa5909e1e1e004aa0f04bc9647fa9ac422558cc255a9749ad","owner changed")
 spec=importlib.util.spec_from_file_location("original_custody_owner",owner);owned=importlib.util.module_from_spec(spec);spec.loader.exec_module(owned)
 raw=(prepared/"REPORT.json").read_bytes();need(sha(raw)=="4ec473e8ddb05d6535a1d0ca1b64486475172b32f4a6f5027914d616d99530fc","preparation receipt changed");parent=json.loads(raw)
 need(parent["status"]=="HOLD" and parent["error"]["message"]=="prior image is not ordinary","prior failure scope differs")
 need(parent["source"]["members"]==5403 and parent["source"]["only_new_delta_path"]=="codex-rs/exec/tests/suite/resume.rs","source scope differs")
 need(parent["calls"][-1]["name"]=="object-integrity" and parent["calls"][-1]["receipt"]["returncode"]==0,"original full object integrity did not complete")
 report["completed_source_stage"]={"report_bytes":len(raw),"report_sha256":sha(raw),"source":parent["source"],"official_tree_materialization":parent["explicit_tree_materialization"],"scope":"source bytes and full Git object integrity only"}
 snap=(prepared/"source-before.json").read_bytes();need(sha(snap)=="d72b5ece79a9d64c2807a2e8e298b9ae21df3773409acf2b73bb0c41ed99dcff","source snapshot changed")
 rows=json.loads(snap)
 def check(row):
  p=source/row["path"];s=p.lstat()
  if row["mode"]=="120000":
   need(stat.S_ISLNK(s.st_mode) and p.resolve().is_relative_to(source),"source link differs");b=os.readlink(p).encode()
  else:
   need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and bool(s.st_mode&0o111)==(row["mode"]=="100755"),"source mode/link differs");b=p.read_bytes()
  actual={"path":row["path"],"mode":row["mode"],"bytes":len(b),"sha256":sha(b),"blob":hashlib.sha1(b"blob "+str(len(b)).encode()+bytes([0])+b).hexdigest()}
  need(actual==row,"source byte differs: "+row["path"]);return actual
 with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:checked=list(pool.map(check,rows))
 need((json.dumps(checked,sort_keys=True)+chr(10)).encode()==snap,"complete source snapshot differs")
 report["source_readback"]={"members":len(rows),"bytes":sum(x["bytes"] for x in rows),"snapshot_sha256":sha(snap),"all_original_members_verified":True}
 copy_program=r'''import hashlib,json,os,pathlib,stat,sys
p=pathlib.Path(sys.argv[1]);target=pathlib.Path(sys.argv[2]);root=pathlib.Path(sys.argv[3])
def ident(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW);before=os.fstat(fd)
assert stat.S_ISREG(before.st_mode) and before.st_uid==os.getuid() and before.st_nlink>=1
links=[]
for d in (root/"debug",root/"debug/deps"):
 for e in os.scandir(d):
  if e.inode()==before.st_ino:
   s=e.stat(follow_symlinks=False)
   if s.st_dev==before.st_dev:
    assert ident(s)==ident(before);links.append(str(d/e.name))
assert len(links)==before.st_nlink and str(p) in links
outfd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o500)
h=hashlib.sha256();size=0
try:
 while True:
  b=os.read(fd,4<<20)
  if not b:break
  h.update(b);size+=len(b);view=memoryview(b)
  while view:
   n=os.write(outfd,view);assert n>0;view=view[n:]
 os.fsync(outfd)
finally:os.close(outfd)
assert size==before.st_size and ident(os.fstat(fd))==ident(before)
os.close(fd)
for name in links:assert ident(os.lstat(name))==ident(before)
copy=hashlib.sha256()
with target.open("rb") as stream:
 for b in iter(lambda:stream.read(4<<20),b""):copy.update(b)
s=target.lstat();assert stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size==size and copy.hexdigest()==h.hexdigest()
print(json.dumps({"source":str(p),"retained":str(target),"bytes":size,"sha256":h.hexdigest(),"original_identity_before_after":ident(before),"all_original_hardlink_paths":links,"retained_nlink":s.st_nlink,"source_modified":False},sort_keys=True))
'''
 (out/"copy-original-image.py").write_text(copy_program)
 custody=out/"prior-image-custody";custody.mkdir(mode=0o700);images=[]
 for name in ("debug/codex-exec","debug/deps/all-e85a334a32ab75e9"):
  p=base/"cargo-target"/name;target=custody/p.name
  data,_=call("retain-prior-"+p.name,["/usr/bin/python3","-I","-B",str(out/"copy-original-image.py"),str(p),str(target),str(base/"cargo-target")])
  images.append(json.loads(data))
  report["prior_image_custody"]=images;save()
 call("fixture-rust-format-check",["/home/qian-qi/.cargo/bin/rustfmt","--edition","2024","--check",str(source/"codex-rs/exec/tests/suite/resume.rs")],timeout=60)
 need(sha((source/"codex-rs/exec/tests/suite/resume.rs").read_bytes())=="0d0a8365d3fe523bf85da903a2dc8fa08138fb2eafb03c32ef668e9db57cdc4e","format mutated fixture")
 need((prepared/"REPORT.json").read_bytes()==raw and (prepared/"source-before.json").read_bytes()==snap,"original source receipt changed")
 report["status"]="SOURCE_AND_PRIOR_IMAGES_CLOSED_NO_TEST_OR_MODEL_EXECUTED"
except BaseException as e:report["error"]={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
finally:
 save();r=(out/"REPORT.json").read_bytes();print(json.dumps({"status":report["status"],"report":str(out/"REPORT.json"),"bytes":len(r),"sha256":sha(r),"error":report.get("error"),"images":report.get("prior_image_custody"),"source_readback":report.get("source_readback")},sort_keys=True),flush=True)
 for f in locks:fcntl.flock(f,fcntl.LOCK_UN);f.close()
sys.exit(0 if report["status"]=="SOURCE_AND_PRIOR_IMAGES_CLOSED_NO_TEST_OR_MODEL_EXECUTED" else 1)
