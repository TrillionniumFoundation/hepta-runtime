import pathlib,json,hashlib,os,stat,subprocess,sys,time,traceback,concurrent.futures,fcntl,importlib.util,difflib
os.umask(0o077)
base=pathlib.Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1")
prior=base/"stage7b-namespace-controls-v2";old=base/"stage7c-resume-http-only-v3/source"
out=base/"stage7d-exec-http-only-common-v1";out.mkdir(mode=0o700,exist_ok=False);source=out/"source"
raw_input=sys.stdin.buffer.read();payload=json.loads(raw_input);(out/"submitted-patch.json").write_bytes(raw_input)
report={"schema":"hepta.runtime.codex-exec-http-only-source.v1","status":"HOLD","source_upstream_commit":"44918ea10c0f99151c6710411b4322c2f5c96bea","official_tree":"6c4d9c247f20ef879c8572eec76798edf9e96425","local_snapshot_commit":"65ff1dc04ebdfba864f46cd9c520d48fc9359753","only_exec_test_fixture_changed":True,"production_websocket_config_changed":False,"original_402_gate_retained":"HOLD","product_model_requests":0,"product_input_count_requests":0,"steps":[]}
started=time.monotonic_ns()
def sha(b):return hashlib.sha256(b).hexdigest()
def required(c,m):
 if not c:raise ValueError(m)
def save():
 report["elapsed_ns"]=time.monotonic_ns()-started;(out/"REPORT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+chr(10))
env={k:v for k,v in os.environ.items() if k in {"HOME","USER","LOGNAME","LANG","LC_ALL","LC_CTYPE","TMPDIR","TERM","XDG_CACHE_HOME","RUSTUP_HOME","CARGO_HOME"}}
env.update(PATH="/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/public-build-tools-v1/uv-prefix/bin:/home/qian-qi/.cargo/bin:/home/qian-qi/.local/bin:/usr/local/bin:/usr/bin:/bin",GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL="/dev/null",GIT_TERMINAL_PROMPT="0",GIT_NO_REPLACE_OBJECTS="1",CARGO_TARGET_DIR=str(base/"cargo-target"),CARGO_BUILD_JOBS="8",PYTHONDONTWRITEBYTECODE="1",RUST_BACKTRACE="0",CARGO_INCREMENTAL="0")
locks=[(base/name).open("a+b") for name in ("stage7b-namespace-build.lock","resume-diagnostic-v1.lock")]
def read_row(root,row):
 p=root/row["path"];st=p.lstat()
 if row["mode"]=="120000":
  required(stat.S_ISLNK(st.st_mode) and p.resolve().is_relative_to(root),"source link escapes");b=os.readlink(p).encode()
 else:
  required(stat.S_ISREG(st.st_mode) and st.st_nlink==1,"source not ordinary");required(bool(st.st_mode&0o111)==(row["mode"]=="100755"),"source mode");b=p.read_bytes()
 required(len(b)==row["bytes"] and sha(b)==row["sha256"],"source bytes differ: "+row["path"])
 after=p.lstat();required((st.st_dev,st.st_ino,st.st_mode,st.st_size,st.st_mtime_ns,st.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_mode,after.st_size,after.st_mtime_ns,after.st_ctime_ns),"source changed while read")
 return b
def call(name,argv,cwd,timeout=120):
 receipt,stdout,stderr=owned.run_owned(argv,cwd=cwd,stdin=b"",output=out/name,timeout_s=timeout,cleanup_s=3,memory_bytes=16<<30,maximum_output=4<<30,env=env)
 report["steps"].append({"phase":name,"call":receipt});save()
 required(receipt["status"]=="RETURNED" and receipt["returncode"]==0 and receipt["termination_confirmed"],name+" failed")
 return stdout,stderr
try:
 for lock in locks:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
 expected_raw=(base/"stage7c-resume-http-only-v3/source-before.json").read_bytes();required(sha(expected_raw)=="d72b5ece79a9d64c2807a2e8e298b9ae21df3773409acf2b73bb0c41ed99dcff","prior full source pin")
 rows=json.loads(expected_raw);required(len(rows)==5403,"prior source count")
 helper=prior/"observer-tools/hia_maintenance_adapter.py";required(sha(helper.read_bytes())=="6ad95dc192748a0fa5909e1e1e004aa0f04bc9647fa9ac422558cc255a9749ad","owned helper changed")
 spec=importlib.util.spec_from_file_location("owned_exec_fixture",helper);owned=importlib.util.module_from_spec(spec);spec.loader.exec_module(owned)
 required(len(payload["entries"])==15 and sum(x["call_sites"] for x in payload["entries"])==38,"fixture scope")
 allowed={x["path"] for x in payload["entries"]};required(all(x.startswith("codex-rs/exec/tests/suite/") for x in allowed),"non Exec test edit")
 required(len(allowed)==15,"duplicate paths")
 call("clone-standalone",["/usr/bin/git","clone","--no-hardlinks","--no-checkout","--local",str(old),str(source)],out)
 call("populate-original-index",["/usr/bin/git","read-tree","HEAD"],source)
 def copy(row):
  b=read_row(old,row);p=source/row["path"];p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
  if row["mode"]=="120000":p.symlink_to(b.decode())
  else:p.write_bytes(b);p.chmod(0o700 if row["mode"]=="100755" else 0o600)
  read_row(source,row);return row
 with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:copied=list(pool.map(copy,rows))
 required(copied==rows,"copy inventory")
 required(not (source/".git/objects/info/alternates").exists(),"alternate object storage")
 stdout,_=call("official-head",["/usr/bin/git","rev-parse","HEAD","HEAD^{tree}"],source)
 required(stdout.decode().splitlines()==[report["local_snapshot_commit"],report["official_tree"]],"official identity differs")
 call("strict-git-objects",["/usr/bin/git","fsck","--strict","--no-reflogs"],source)
 changes=[]
 for entry in payload["entries"]:
  p=source/entry["path"]
  if entry["before"] is None:required(not p.exists(),"new fixture already exists")
  else:required(p.read_bytes()==entry["before"].encode(),"patch preimage differs: "+entry["path"])
  p.write_text(entry["content"]);p.chmod(0o600)
  changes.append({"path":entry["path"],"before_sha256":None if entry["before"] is None else sha(entry["before"].encode()),"submitted_sha256":sha(entry["content"].encode()),"call_sites":entry["call_sites"]})
 report["changes"]=changes;save()
 call("original-complete-formatter",["/home/qian-qi/.cargo/bin/just","fmt"],source/"codex-rs",1800)
 final=[]
 for row in rows:
  p=source/row["path"]
  if row["path"] not in allowed:read_row(source,row)
  raw=os.readlink(p).encode() if row["mode"]=="120000" else p.read_bytes()
  final.append({"path":row["path"],"mode":row["mode"],"bytes":len(raw),"sha256":sha(raw),"blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+bytes([0])+raw).hexdigest()})
 newpath="codex-rs/exec/tests/suite/http_only_fixture.rs";raw=(source/newpath).read_bytes();final.append({"path":newpath,"mode":"100644","bytes":len(raw),"sha256":sha(raw),"blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+bytes([0])+raw).hexdigest()});final.sort(key=lambda x:x["path"])
 untracked,_=call("unregistered-paths",["/usr/bin/git","ls-files","--others","--exclude-standard","-z"],source)
 orig_manifest=json.loads((prior/"submitted-input.json").read_bytes())["manifest"]["files"]
 original_untracked={x["path"] for x in orig_manifest if not (source/".git").is_file()}
 originals=subprocess.run(["/usr/bin/git","ls-tree","-r","--name-only","-z","HEAD"],cwd=source,env=env,capture_output=True,check=True,timeout=30).stdout
 tracked={x.decode() for x in originals.split(bytes([0])) if x}
 required({x.decode() for x in untracked.split(bytes([0])) if x}=={x["path"] for x in final}-tracked,"unexpected new source path")
 snapshot=(json.dumps(final,sort_keys=True)+chr(10)).encode();(out/"source-before.json").write_bytes(snapshot)
 report["source_before"]={"members":len(final),"bytes":len(snapshot),"sha256":sha(snapshot)}
 before_map={x["path"]:x for x in rows};changed=[x["path"] for x in final if x["path"] not in before_map or x!=before_map[x["path"]]]
 required(set(changed)==allowed,"formatter changed unrelated source")
 source_dir=out/"candidate";patch=[]
 for entry in payload["entries"]:
  p=source/entry["path"];raw=p.read_bytes();q=source_dir/entry["path"];q.parent.mkdir(mode=0o700,parents=True,exist_ok=True);q.write_bytes(raw)
  patch.extend(difflib.unified_diff(("" if entry["before"] is None else entry["before"]).splitlines(True),raw.decode().splitlines(True),fromfile="a/"+entry["path"],tofile="b/"+entry["path"]))
 (out/"exec-http-only-fixture.patch").write_text("".join(patch))
 with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:list(pool.map(lambda row:read_row(old,row),rows))
 report["prior_source_after_equal"]=True;report["changed_paths"]=changed;report["candidate_files"]=[{"path":e["path"],"bytes":(source/e["path"]).stat().st_size,"sha256":sha((source/e["path"]).read_bytes())} for e in payload["entries"]]
 report["status"]="SOURCE_AND_ORIGINAL_FORMATTER_PASS_TESTS_PENDING"
except BaseException as e:report["error"]={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
finally:
 save();raw=(out/"REPORT.json").read_bytes();print(json.dumps({"status":report["status"],"report":str(out/"REPORT.json"),"bytes":len(raw),"sha256":sha(raw),"error":report.get("error"),"source_before":report.get("source_before")}),flush=True)
 for lock in locks:fcntl.flock(lock,fcntl.LOCK_UN);lock.close()
sys.exit(0 if report["status"]=="SOURCE_AND_ORIGINAL_FORMATTER_PASS_TESTS_PENDING" else 1)
