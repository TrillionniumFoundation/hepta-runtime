import concurrent.futures,fcntl,hashlib,importlib.util,json,os,pathlib,stat,sys,time,traceback
os.umask(0o077)
base=pathlib.Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1")
root=base/"stage8-frozen-maintenance-tools-v1";source=root/"source";out=root/"original-project-fix-v1"
out.mkdir(mode=0o700,exist_ok=False)
r={"schema":"hepta.runtime.codex-maintenance-stage8-original-project-fix.v1","status":"HOLD","model_requests":0,"input_count_requests":0,"work_seconds":1800,"cleanup_seconds":3,"source_parent_changed":False,"calls":[]}
start=time.monotonic_ns();locks=[]
def sha(b):return hashlib.sha256(b).hexdigest()
def need(ok,msg):
 if not ok:raise ValueError(msg)
def save():
 r["elapsed_ns"]=time.monotonic_ns()-start;(out/"REPORT.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
env={k:v for k,v in os.environ.items() if k in {"HOME","USER","LOGNAME","LANG","LC_ALL","LC_CTYPE","TMPDIR","TERM","XDG_CACHE_HOME","RUSTUP_HOME","CARGO_HOME"}}
env.update(PATH="/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/public-build-tools-v1/uv-prefix/bin:/home/qian-qi/.cargo/bin:/home/qian-qi/.local/bin:/usr/local/bin:/usr/bin:/bin",GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL="/dev/null",GIT_TERMINAL_PROMPT="0",GIT_NO_REPLACE_OBJECTS="1",PYTHONDONTWRITEBYTECODE="1",CARGO_TARGET_DIR=str(base/"cargo-target"),CARGO_BUILD_JOBS="8",RUST_BACKTRACE="0",CARGO_INCREMENTAL="0")
rows=None;before=None;allowed=set()
def snapshot(*,allow_changes):
 result=[]
 def read(row):
  rel=row["path"];p=source/rel;s=p.lstat()
  if row["mode"]=="120000":
   need(stat.S_ISLNK(s.st_mode) and p.resolve().is_relative_to(source),"registered link changed");raw=os.readlink(p).encode()
  else:
   need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and bool(s.st_mode&0o111)==(row["mode"]=="100755"),"registered mode changed");raw=p.read_bytes()
  if not allow_changes or rel not in allowed:need(sha(raw)==row["sha256"] and len(raw)==row["bytes"],"registered source changed: "+rel)
  return {"path":rel,"mode":row["mode"],"bytes":len(raw),"sha256":sha(raw),"blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
 with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:result=list(pool.map(read,rows))
 return json.dumps(result,sort_keys=True,indent=2).encode()+b"\n"
try:
 for name in ("stage7b-namespace-build.lock","resume-diagnostic-v1.lock"):
  f=(base/name).open("a+b");fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB);locks.append(f)
 format_raw=(root/"format-v1/REPORT.json").read_bytes();format_report=json.loads(format_raw)
 need(format_report["status"]=="PASS_ORIGINAL_COMPLETE_FORMATTER_SOURCE_CLOSED_NATIVE_TESTS_PENDING","original formatter not passed")
 r["formatter_dependency"]={"path":str(root/"format-v1/REPORT.json"),"bytes":len(format_raw),"sha256":sha(format_raw)}
 raw=(root/"format-v1/source-after.json").read_bytes();need(sha(raw)==format_report["source_after_sha256"],"formatted source manifest changed")
 rows=json.loads(raw);allowed=set(format_report["changed_paths"])
 need(len(rows)==5412 and len(allowed)==16,"private source inventory differs")
 before=snapshot(allow_changes=False);need(before==raw,"source preimage not exact");(out/"source-before.json").write_bytes(before)
 r["source_before_sha256"]=sha(before);save()
 helper=base/"stage7b-namespace-controls-v2/observer-tools/hia_maintenance_adapter.py"
 need(sha(helper.read_bytes())=="6ad95dc192748a0fa5909e1e1e004aa0f04bc9647fa9ac422558cc255a9749ad","owned helper changed")
 spec=importlib.util.spec_from_file_location("stage8_fix_owned",helper);owned=importlib.util.module_from_spec(spec);spec.loader.exec_module(owned)
 argv=["/home/qian-qi/.cargo/bin/just","fix","-p","codex-tools","-p","codex-api","-p","codex-core","-p","codex-exec","--features","codex-exec/maintenance-inspection","--locked","--allow-staged"]
 r["argv"]=argv;r["allow_staged_scope"]="only this independently copied, completely registered private source index";save()
 rec,o,e=owned.run_owned(argv,cwd=source/"codex-rs",stdin=b"",output=out/"original-fix",timeout_s=1800,cleanup_s=3,memory_bytes=16<<30,maximum_output=4<<30,env=env)
 r["calls"].append({"label":"original-project-fix","receipt":rec});r["command_receipt"]=rec;r["stdout"]={"bytes":len(o),"sha256":sha(o)};r["stderr"]={"bytes":len(e),"sha256":sha(e)};r["stderr_tail"]=e.decode("utf-8",errors="replace")[-7000:];save()
 after=snapshot(allow_changes=True);(out/"source-after.json").write_bytes(after)
 r["source_after_sha256"]=sha(after);r["source_before_after_equal"]=after==before
 amap={x["path"]:x for x in json.loads(after)}
 r["actual_source_changes"]=[{"path":x["path"],"before":x["sha256"],"after":amap[x["path"]]["sha256"]} for x in rows if x["sha256"]!=amap[x["path"]]["sha256"]]
 need(rec["status"]=="RETURNED" and rec["returncode"]==0 and rec["termination_confirmed"],"original project fix failed; original outputs retained")
 r["status"]="PASS_ORIGINAL_PROJECT_FIX_TESTS_PENDING"
except BaseException as e:r["error"]={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
finally:
 if rows is not None and before is not None and "source_after_sha256" not in r:
  try:
   after=snapshot(allow_changes=True);(out/"source-after.json").write_bytes(after);r["source_after_sha256"]=sha(after);r["source_before_after_equal"]=after==before
  except BaseException as e:r["postcheck_error"]={"type":type(e).__name__,"message":str(e)}
 save()
 for f in locks:fcntl.flock(f,fcntl.LOCK_UN);f.close()
raw=(out/"REPORT.json").read_bytes()
print(json.dumps({"status":r["status"],"report":str(out/"REPORT.json"),"bytes":len(raw),"sha256":sha(raw),"error":r.get("error"),"postcheck_error":r.get("postcheck_error"),"command_receipt":r.get("command_receipt"),"actual_source_changes":r.get("actual_source_changes"),"stderr_tail":r.get("stderr_tail")},sort_keys=True),flush=True)
sys.exit(0 if r["status"].startswith("PASS_") else 1)
