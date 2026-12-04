import concurrent.futures,fcntl,hashlib,importlib.util,json,os,pathlib,re,stat,sys,time,traceback
os.umask(0o077)
base=pathlib.Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1")
prepared=base/"stage7c-resume-http-only-v3";source=prepared/"source"
out=base/"stage7c-http-only-build-and-single-v1";out.mkdir(mode=0o700)
report={"schema":"hepta.runtime.codex-http-only-original-resume-single.v1","status":"HOLD","source_revision":"7c-pending","qualification_claim":False,"model_requests":0,"input_token_count_requests":0,"study_cell_started":False,"production_websocket_retry_changed":False,"original_single_test_seconds":60,"original_build_seconds":1800,"cleanup_seconds":3,"calls":[]}
start=time.monotonic_ns();locks=[]
def sha(b):return hashlib.sha256(b).hexdigest()
def need(c,m):
 if not c:raise ValueError(m)
def save():
 report["elapsed_ns"]=time.monotonic_ns()-start;(out/"REPORT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+chr(10))
env={k:v for k,v in os.environ.items() if k in {"HOME","USER","LOGNAME","LANG","LC_ALL","LC_CTYPE","TMPDIR","TERM","XDG_CACHE_HOME","RUSTUP_HOME","CARGO_HOME"}}
env.update(PATH="/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/public-build-tools-v1/uv-prefix/bin:/home/qian-qi/.cargo/bin:/home/qian-qi/.local/bin:/usr/local/bin:/usr/bin:/bin",GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL="/dev/null",GIT_TERMINAL_PROMPT="0",GIT_NO_REPLACE_OBJECTS="1",CARGO_TARGET_DIR=str(base/"cargo-target"),CARGO_BUILD_JOBS="8",PYTHONDONTWRITEBYTECODE="1",RUST_BACKTRACE="0",CARGO_INCREMENTAL="0")
def run(name,argv,seconds):
 receipt,stdout,stderr=owned.run_owned(argv,cwd=source/"codex-rs",stdin=b"",output=out/name,timeout_s=seconds,cleanup_s=3,memory_bytes=16<<30,maximum_output=4<<30,env=env)
 report["calls"].append({"name":name,"receipt":receipt});save()
 need(receipt["status"]=="RETURNED" and receipt["returncode"]==0 and receipt["termination_confirmed"],"original-budget command failed: "+name)
 return stdout,stderr
def snapshot(rows):
 def one(row):
  p=source/row["path"];s=p.lstat()
  if row["mode"]=="120000":
   need(stat.S_ISLNK(s.st_mode) and p.resolve().is_relative_to(source),"source link differs");data=os.readlink(p).encode()
  else:
   need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and bool(s.st_mode&0o111)==(row["mode"]=="100755"),"source file mode differs");data=p.read_bytes()
  actual={"path":row["path"],"mode":row["mode"],"bytes":len(data),"sha256":sha(data),"blob":hashlib.sha1(b"blob "+str(len(data)).encode()+bytes([0])+data).hexdigest()}
  need(actual==row,"source member changed: "+row["path"]);return actual
 with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:actual=list(pool.map(one,rows))
 return (json.dumps(actual,sort_keys=True)+chr(10)).encode()
def image(path):
 s0=path.lstat();need(stat.S_ISREG(s0.st_mode) and s0.st_uid==os.getuid(),"build image invalid")
 h=hashlib.sha256()
 with path.open("rb") as f:
  for b in iter(lambda:f.read(4<<20),b""):h.update(b)
 s1=path.lstat();need((s0.st_dev,s0.st_ino,s0.st_mode,s0.st_nlink,s0.st_size,s0.st_mtime_ns,s0.st_ctime_ns)==(s1.st_dev,s1.st_ino,s1.st_mode,s1.st_nlink,s1.st_size,s1.st_mtime_ns,s1.st_ctime_ns),"image changed during capture")
 return {"path":str(path),"bytes":s0.st_size,"sha256":h.hexdigest(),"mode":s0.st_mode&0o777,"nlink":s0.st_nlink}
try:
 for name in ("stage7b-namespace-build.lock","resume-diagnostic-v1.lock"):
  f=(base/name).open("a+b");fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB);locks.append(f)
 owner=base/"stage7b-namespace-controls-v2/observer-tools/hia_maintenance_adapter.py"
 need(sha(owner.read_bytes())=="6ad95dc192748a0fa5909e1e1e004aa0f04bc9647fa9ac422558cc255a9749ad","original owner changed")
 spec=importlib.util.spec_from_file_location("original_resume_owner",owner);owned=importlib.util.module_from_spec(spec);spec.loader.exec_module(owned)
 custody_path=base/"stage7c-http-only-source-custody-v1/REPORT.json";custody_raw=custody_path.read_bytes()
 need(sha(custody_raw)=="8b26d1cf45c6618e1b615f8ad3e56ff31c228b213ca4f3a21b38c361aa391469","source custody report differs")
 custody=json.loads(custody_raw);need(custody["status"]=="SOURCE_AND_PRIOR_IMAGES_CLOSED_NO_TEST_OR_MODEL_EXECUTED","source custody incomplete")
 report["source_custody"]={"path":str(custody_path),"bytes":len(custody_raw),"sha256":sha(custody_raw)}
 snapshot_raw=(prepared/"source-before.json").read_bytes();need(sha(snapshot_raw)=="d72b5ece79a9d64c2807a2e8e298b9ae21df3773409acf2b73bb0c41ed99dcff","source inventory changed");rows=json.loads(snapshot_raw)
 actual=snapshot(rows);need(actual==snapshot_raw,"source-before differs");(out/"source-before.json").write_bytes(actual)
 report["source"]={"path":str(source),"members":len(rows),"snapshot_bytes":len(actual),"snapshot_sha256":sha(actual),"only_new_delta_path":"codex-rs/exec/tests/suite/resume.rs","candidate_file_sha256":"0d0a8365d3fe523bf85da903a2dc8fa08138fb2eafb03c32ef668e9db57cdc4e","official_tree":"6c4d9c247f20ef879c8572eec76798edf9e96425"}
 fixture=base/"stage7b-original-resume-local-git-fixture-v1/fixture-git.conf";fixture_raw=fixture.read_bytes()
 need(sha(fixture_raw)=="a35a6277d34f930cbeb3bfb63d4d36938c11ff7b304695d98fc43f391d9be438","exact local Git fixture changed")
 env["GIT_CONFIG_GLOBAL"]=str(fixture)
 report["fixture"]={"path":str(fixture),"bytes":len(fixture_raw),"sha256":sha(fixture_raw),"account_global_config_modified":False}
 save()
 stdout,stderr=run("build",["/home/qian-qi/.cargo/bin/cargo","test","-p","codex-exec","--test","all","--features","codex-exec/maintenance-inspection","--locked","--no-run","--message-format=json"],1800)
 events=[]
 for line in stdout.splitlines():
  if line.strip():events.append(json.loads(line))
 need(events and events[-1].get("reason")=="build-finished" and events[-1].get("success") is True,"cargo successful terminal artifact absent")
 candidates=[x for x in events if x.get("reason")=="compiler-artifact" and x.get("target",{}).get("name")=="all" and "test" in x.get("target",{}).get("kind",[]) and x.get("executable")]
 need(len(candidates)==1,"exact target test executable ambiguous")
 executable=pathlib.Path(candidates[0]["executable"]);need(executable.is_relative_to(base/"cargo-target"),"target executable outside owned target")
 report["built_images"]={"test":image(executable),"cli":image(base/"cargo-target/debug/codex-exec")};save()
 test_name="suite::resume::exec_resume_last_respects_cwd_filter_and_all_flag"
 stdout,stderr=run("single-test",[str(executable),test_name,"--exact","--nocapture","--test-threads=1"],60)
 text=stdout.decode();need(re.search(r"test result: ok[.] 1 passed; 0 failed; 0 ignored;",text) is not None,"original target test did not pass")
 metadata=[]
 for line in (stdout+bytes([10])+stderr).splitlines():
  marker=b"HIA_HTTP_ONLY_RESUME_PHASE "
  if marker in line:
   at=line.index(marker);metadata.append(json.loads(line[at+len(marker):]))
 need(len(metadata)==5 and [x["phase"] for x in metadata]==list(range(1,6)),"five actual CLI request observations absent")
 for i,row in enumerate(metadata,1):
  need(row["schema"]=="hepta.codex.http-only-resume-observation.v1" and row["websocket_upgrades"]==i and row["http_posts"]==i,"actual HTTP-only handshake accounting differs")
  req=row["requests"];need(len(req)==2*i,"unexpected response request count")
  need(all(set(x)=={"method","path","upgrade"} and x["path"]=="/v1/responses" for x in req),"unexpected protocol or sensitive metadata")
  need(sum(x["method"]=="GET" and x["upgrade"]=="websocket" for x in req)==i and sum(x["method"]=="POST" for x in req)==i,"actual upgrade/SSE evidence differs")
 report["http_observations"]=metadata
 need(image(executable)==report["built_images"]["test"] and image(base/"cargo-target/debug/codex-exec")==report["built_images"]["cli"],"executed image changed")
 actual=snapshot(rows);(out/"source-after.json").write_bytes(actual);need(actual==snapshot_raw,"source-after differs")
 need(custody_path.read_bytes()==custody_raw and fixture.read_bytes()==fixture_raw,"parent evidence or local fixture changed")
 report["source_before_after_equal"]=True;report["status"]="ORIGINAL_SINGLE_TEST_AND_HTTP_METADATA_PASS_COMPLETE_GATE_PENDING"
except BaseException as e:report["error"]={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
finally:
 save();raw=(out/"REPORT.json").read_bytes();print(json.dumps({"status":report["status"],"report":str(out/"REPORT.json"),"bytes":len(raw),"sha256":sha(raw),"error":report.get("error"),"http_observations":report.get("http_observations"),"built_images":report.get("built_images")},sort_keys=True),flush=True)
 for f in locks:fcntl.flock(f,fcntl.LOCK_UN);f.close()
sys.exit(0 if report["status"]=="ORIGINAL_SINGLE_TEST_AND_HTTP_METADATA_PASS_COMPLETE_GATE_PENDING" else 1)
