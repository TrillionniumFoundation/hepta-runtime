import fcntl,hashlib,importlib.util,json,os,pathlib,sys,time,traceback
os.umask(0o077)
base=pathlib.Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1")
prior=base/"stage7b-namespace-controls-v2";diag=base/"stage7b-original-resume-syscall-diagnosis-v1";source=prior/"source"
out=base/"stage7b-original-resume-local-git-fixture-v2"
out.mkdir(mode=0o700,exist_ok=False)
lock=(base/"resume-diagnostic-v1.lock").open("a+b");fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
report={"schema":"hepta.runtime.original-resume-local-git-fixture.v1","status":"HOLD","original_full_gate_status":"HOLD","prior_trace_status":"HOLD","upstream_source":"44918ea10c0f99151c6710411b4322c2f5c96bea","fixture_source":"codex-rs/core-plugins/src/startup_sync_tests.rs::sync_openai_plugins_repo_via_git_succeeds_with_local_rewritten_remote","test_source_changed":False,"test_binary_changed":False,"test_assertions_disabled":False,"plugins_disabled":False,"user_global_config_modified":False,"test_budget_seconds":60,"cleanup_seconds":3,"test_threads":1,"whole_project_gate_rerun":False,"product_model_requests":0,"product_input_count_requests":0,"provider_admitted":False,"commands":[]}
started=time.monotonic_ns()
def sha(b):return hashlib.sha256(b).hexdigest()
def save():
 report["elapsed_ns"]=time.monotonic_ns()-started
 (out/"REPORT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
def fp(p):
 s=p.stat();h=hashlib.sha256()
 with p.open("rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 t=p.stat();assert (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)==(t.st_dev,t.st_ino,t.st_size,t.st_mtime_ns,t.st_ctime_ns)
 return {"path":str(p),"bytes":s.st_size,"sha256":h.hexdigest(),"dev":s.st_dev,"inode":s.st_ino,"mode":s.st_mode&0o777,"mtime_ns":s.st_mtime_ns,"ctime_ns":s.st_ctime_ns}
try:
 oldraw=(diag/"REPORT.json").read_bytes();assert sha(oldraw)=="815a19291fc208e890322c3ebdf1bc5291cb9c388b4c4e25f7aa815892349716";old=json.loads(oldraw)
 for row in old["source_inputs"].values():assert fp(pathlib.Path(row["path"]))==row,"original source changed"
 binary=pathlib.Path(old["test_binary"]["path"]);cli=pathlib.Path(old["cli_binary"]["path"])
 assert fp(binary)==old["test_binary"] and fp(cli)==old["cli_binary"]
 report["test_binary"]=old["test_binary"];report["cli_binary"]=old["cli_binary"];report["original_sources"]=old["source_inputs"]
 spec=importlib.util.spec_from_file_location("resume_fixture_owned",prior/"observer-tools/hia_maintenance_adapter.py");owned=importlib.util.module_from_spec(spec);spec.loader.exec_module(owned)
 env={k:v for k,v in os.environ.items() if k in {"HOME","USER","LOGNAME","LANG","LC_ALL","LC_CTYPE","TMPDIR","TERM","XDG_CACHE_HOME","RUSTUP_HOME","CARGO_HOME"}}
 env.update(PATH="/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/public-build-tools-v1/uv-prefix/bin:/home/qian-qi/.cargo/bin:/home/qian-qi/.local/bin:/usr/local/bin:/usr/bin:/bin",GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL="/dev/null",GIT_TERMINAL_PROMPT="0",CARGO_TARGET_DIR=str(base/"cargo-target"),CARGO_BUILD_JOBS="8",PYTHONDONTWRITEBYTECODE="1",RUST_BACKTRACE="0",CARGO_INCREMENTAL="0",CARGO_MANIFEST_DIR=str(source/"codex-rs/exec"))
 def call(name,argv,cwd,budget,call_env,expected=0):
  receipt,stdout,stderr=owned.run_owned(argv,cwd=cwd,stdin=b"",output=out/name,timeout_s=budget,cleanup_s=3,memory_bytes=16<<30,maximum_output=4<<30,env=call_env)
  report["commands"].append({"name":name,"call":receipt});save()
  if expected is not None:assert receipt["status"]=="RETURNED" and receipt["returncode"]==expected and receipt["termination_confirmed"],name+" failed"
  return receipt,stdout,stderr
 previous=base/"stage7b-original-resume-local-git-fixture-v1"
 previous_raw=(previous/"REPORT.json").read_bytes();assert sha(previous_raw)=="aa33ab30d727b7bba272dc68f1f932c72ca7f9d70e19db6a81d8156636d4b0bc"
 previous_report=json.loads(previous_raw);assert previous_report["status"]=="HOLD" and "test" not in previous_report
 for row in previous_report["commands"]:
  receipt=row["call"]
  assert receipt["status"]=="RETURNED" and receipt["termination_confirmed"]
  assert receipt["returncode"]==(128 if row["name"]=="fixture-refuse-unrelated-https" else 0)
  for pin in receipt["files"].values():
   b=pathlib.Path(pin["path"]).read_bytes();assert sha(b)==pin["sha256"] and len(b)==pin["bytes"]
 assert (previous/"fixture-refuse-unrelated-https/stderr").read_bytes()=="fatal: 传输 'https' 不允许\n".encode()
 fixture=previous_report["fixture"];work=previous/"fixture-work";remote=pathlib.Path(fixture["remote"]);cfg=pathlib.Path(fixture["config"]["path"]);head=fixture["head"]
 assert remote==previous/"fixture-remote.git" and cfg==previous/"fixture-git.conf" and fp(cfg)==fixture["config"]
 trace=out/"git-trace2.jsonl"
 fixture_env={**env,"GIT_CONFIG_GLOBAL":str(cfg),"GIT_TRACE2_EVENT":str(trace)}
 report["fixture"]=fixture
 report["predecessor"]={"path":str(previous/"REPORT.json"),"bytes":len(previous_raw),"sha256":sha(previous_raw),"status":"HOLD","test_executed":False,"reason":"Git refused HTTPS in the actual Chinese locale; observer had required an English literal.","completed_preparation_commands":previous_report["commands"]}
 report["environment_delta"]={"GIT_CONFIG_GLOBAL":{"original":"/dev/null","fixture":str(cfg)},"GIT_TRACE2_EVENT":{"original":None,"fixture":str(trace)},"negative_control_only_locale":{"LANG":"C","LC_ALL":"C"}}
 _,ls,_=call("fixture-actual-ls-remote",["/usr/bin/git","ls-remote","https://github.com/openai/plugins.git","HEAD"],out,30,fixture_env)
 assert ls.decode().strip()==head+"\tHEAD"
 for i,(name,pin) in enumerate(fixture["members"].items()):
  _,actual,_=call("fixture-member-"+str(i),["/usr/bin/git","--git-dir",str(remote),"show",head+":"+name],out,30,fixture_env)
  assert len(actual)==pin["bytes"] and sha(actual)==pin["sha256"],"local fixture Git object differs"
 rc,_,bad=call("fixture-refuse-unrelated-https",["/usr/bin/git","ls-remote","https://example.invalid/prohibited.git","HEAD"],out,30,{**fixture_env,"LANG":"C","LC_ALL":"C"},expected=None)
 assert rc["status"]=="RETURNED" and rc["returncode"]!=0 and rc["termination_confirmed"] and b"transport 'https' not allowed" in bad
 report["fixture_transport_refusal"]=True;save()
 args=[str(binary),"suite::resume::exec_resume_last_respects_cwd_filter_and_all_flag","--exact","--nocapture","--test-threads=1"]
 receipt,stdout,stderr=call("original-test",args,source/"codex-rs",60,fixture_env,expected=None)
 report["test"]={"call":receipt,"stdout":{"bytes":len(stdout),"sha256":sha(stdout),"text":stdout.decode()},"stderr":{"bytes":len(stderr),"sha256":sha(stderr),"text":stderr.decode()}}
 data=trace.read_bytes();assert len(data)<=16<<20
 rows=[json.loads(line) for line in data.splitlines()]
 upload=[r for r in rows if r.get("event")=="child_start" and any("git-upload-pack" in str(x) and str(remote) in str(x) for x in r.get("argv",[]))]
 report["git_trace"]={"path":str(trace),"bytes":len(data),"sha256":sha(data),"events":len(rows),"actual_file_upload_pack":upload}
 assert upload,"actual local Git upload-pack was not observed"
 assert fp(binary)==old["test_binary"] and fp(cli)==old["cli_binary"]
 for row in old["source_inputs"].values():assert fp(pathlib.Path(row["path"]))==row,"original source changed"
 assert fp(cfg)==report["fixture"]["config"]
 report["original_inputs_unchanged"]=True
 if receipt["status"]=="RETURNED" and receipt["returncode"]==0 and receipt["termination_confirmed"] and b"1 passed; 0 failed" in stdout:
  report["status"]="LOCAL_GIT_FIXTURE_SINGLE_TEST_PASS_ORIGINAL_GATE_HOLD"
except BaseException as e:report["error"]={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
finally:
 save();raw=(out/"REPORT.json").read_bytes()
 print(json.dumps({"status":report["status"],"report":str(out/"REPORT.json"),"bytes":len(raw),"sha256":sha(raw),"error":report.get("error"),"test_status":report.get("test",{}).get("call",{}).get("status"),"returncode":report.get("test",{}).get("call",{}).get("returncode"),"termination_confirmed":report.get("test",{}).get("call",{}).get("termination_confirmed"),"body_stdout":report.get("test",{}).get("stdout",{}).get("text"),"git_trace":{k:v for k,v in report.get("git_trace",{}).items() if k!="actual_file_upload_pack"}},sort_keys=True),flush=True)
 fcntl.flock(lock,fcntl.LOCK_UN);lock.close()
sys.exit(0 if report["status"]=="LOCAL_GIT_FIXTURE_SINGLE_TEST_PASS_ORIGINAL_GATE_HOLD" else 1)
