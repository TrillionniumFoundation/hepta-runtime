import concurrent.futures,fcntl,hashlib,importlib.util,json,os,pathlib,stat,sys,time,traceback
os.umask(0o077)
base=pathlib.Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1")
root=base/"stage8-frozen-maintenance-tools-v1";source=root/"source";out=root/"format-v1"
out.mkdir(mode=0o700,exist_ok=False)
r={"schema":"hepta.runtime.codex-maintenance-stage8-format.v1","status":"HOLD","model_requests":0,"input_count_requests":0,"calls":[]}
start=time.monotonic_ns();locks=[]
def sha(b):return hashlib.sha256(b).hexdigest()
def need(ok,msg):
 if not ok:raise ValueError(msg)
def save():
 r["elapsed_ns"]=time.monotonic_ns()-start;(out/"REPORT.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
env={k:v for k,v in os.environ.items() if k in {"HOME","USER","LOGNAME","LANG","LC_ALL","LC_CTYPE","TMPDIR","TERM","XDG_CACHE_HOME","RUSTUP_HOME","CARGO_HOME"}}
env.update(PATH="/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/public-build-tools-v1/uv-prefix/bin:/home/qian-qi/.cargo/bin:/home/qian-qi/.local/bin:/usr/local/bin:/usr/bin:/bin",GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL="/dev/null",GIT_TERMINAL_PROMPT="0",GIT_NO_REPLACE_OBJECTS="1",PYTHONDONTWRITEBYTECODE="1",CARGO_TARGET_DIR=str(base/"cargo-target"),CARGO_BUILD_JOBS="8",RUST_BACKTRACE="0",CARGO_INCREMENTAL="0")
try:
 for name in ("stage7b-namespace-build.lock","resume-diagnostic-v1.lock"):
  f=(base/name).open("a+b");fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB);locks.append(f)
 patch=json.loads((root/"patch-v1/REPORT.json").read_bytes())
 need(patch["status"]=="APPLIED_PRIVATE_SCOPE_AND_LOSSLESS_SCHEMA_PENDING_FORMAT_AND_NATIVE_TESTS","patch not materialized")
 base_rows=json.loads((root/"source-before.json").read_bytes())
 rowmap={x["path"]:x for x in base_rows};allowed={x["path"] for x in patch["changes"]}
 for row in patch["changes"]:
  raw=(source/row["path"]).read_bytes();need(len(raw)==row["bytes"] and sha(raw)==row["after_sha256"],"patch source changed")
  rowmap[row["path"]]={"path":row["path"],"mode":"100644","bytes":len(raw),"sha256":sha(raw),"blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
 before=json.dumps(sorted(rowmap.values(),key=lambda x:x["path"]),sort_keys=True,indent=2).encode()+b"\n"
 (out/"source-before.json").write_bytes(before)
 helper=base/"stage7b-namespace-controls-v2/observer-tools/hia_maintenance_adapter.py"
 need(sha(helper.read_bytes())=="6ad95dc192748a0fa5909e1e1e004aa0f04bc9647fa9ac422558cc255a9749ad","owned helper changed")
 spec=importlib.util.spec_from_file_location("stage8_owned",helper);owned=importlib.util.module_from_spec(spec);spec.loader.exec_module(owned)
 for label,argv,budget,cwd in [
  ("source-git-init",["/usr/bin/git","init","--quiet"],30,source),
  ("source-git-index",["/usr/bin/git","add","--all"],60,source),
  ("original-complete-formatter",["/home/qian-qi/.cargo/bin/just","fmt"],1800,source/"codex-rs")]:
  rec,o,e=owned.run_owned(argv,cwd=cwd,stdin=b"",output=out/label,timeout_s=budget,cleanup_s=3,memory_bytes=16<<30,maximum_output=4<<30,env=env)
  r["calls"].append({"label":label,"argv":argv,"receipt":rec,"stdout_sha256":sha(o),"stderr_sha256":sha(e),"stderr_tail":e.decode("utf-8",errors="replace")[-2000:]});save()
  need(rec["status"]=="RETURNED" and rec["returncode"]==0 and rec["termination_confirmed"],"source preparation or original formatter failed")
 after=[]
 for rel,row in sorted(rowmap.items()):
  p=source/rel;s=p.lstat()
  if row["mode"]=="120000":
   need(stat.S_ISLNK(s.st_mode) and p.resolve().is_relative_to(source),"source symlink differs");raw=os.readlink(p).encode()
  else:
   need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and bool(s.st_mode&0o111)==(row["mode"]=="100755"),"source mode differs")
   raw=p.read_bytes()
  if rel not in allowed:need(len(raw)==row["bytes"] and sha(raw)==row["sha256"],"formatter changed unrelated source: "+rel)
  after.append({"path":rel,"mode":row["mode"],"bytes":len(raw),"sha256":sha(raw),"blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()})
 after_raw=json.dumps(after,sort_keys=True,indent=2).encode()+b"\n";(out/"source-after.json").write_bytes(after_raw)
 auxiliary=[]
 for current,dirs,files in os.walk(source,followlinks=False):
  parent=pathlib.Path(current)
  if parent==source:dirs[:]=[d for d in dirs if d!=".git"]
  for name in list(dirs):
   p=parent/name
   if p.is_symlink():files.append(name);dirs.remove(name)
  for name in files:
   p=parent/name;rel=p.relative_to(source).as_posix()
   if rel in rowmap:continue
   s=p.lstat()
   if stat.S_ISLNK(s.st_mode):raw=os.readlink(p).encode();kind="symlink";need(p.resolve().is_relative_to(pathlib.Path("/home/qian-qi")),"formatter external symlink outside user root")
   else:need(stat.S_ISREG(s.st_mode),"formatter auxiliary kind unsupported");raw=p.read_bytes();kind="regular"
   auxiliary.append({"path":rel,"kind":kind,"mode":stat.S_IMODE(s.st_mode),"bytes":len(raw),"sha256":sha(raw),"identity":[s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns]})
 auxraw=json.dumps(sorted(auxiliary,key=lambda x:x["path"]),sort_keys=True,indent=2).encode()+b"\n";(out/"formatter-auxiliary.json").write_bytes(auxraw)
 r.update(status="PASS_ORIGINAL_COMPLETE_FORMATTER_SOURCE_CLOSED_NATIVE_TESTS_PENDING",registered_source_count=len(after),registered_source_bytes=sum(x["bytes"] for x in after),source_after_sha256=sha(after_raw),formatter_auxiliary_count=len(auxiliary),formatter_auxiliary_sha256=sha(auxraw),changed_paths=sorted(allowed))
except BaseException as e:r["error"]={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
finally:
 save()
 for f in locks:fcntl.flock(f,fcntl.LOCK_UN);f.close()
raw=(out/"REPORT.json").read_bytes()
print(json.dumps({"status":r["status"],"report":str(out/"REPORT.json"),"sha256":sha(raw),"bytes":len(raw),"error":r.get("error"),"calls":[{"label":x["label"],"receipt":x["receipt"]} for x in r["calls"]],"source_after_sha256":r.get("source_after_sha256")},sort_keys=True),flush=True)
sys.exit(0 if r["status"].startswith("PASS_") else 1)
