import fcntl,hashlib,importlib.util,json,os,pathlib,stat,subprocess,sys,time,traceback
os.umask(0o077)
base=pathlib.Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1")
prior=base/"stage7b-namespace-controls-v2";source=base/"stage7c-resume-http-only-v3/source"
out=base/"stage7c-original-project-gate-http-only-v1";out.mkdir(mode=0o700,exist_ok=False)
payload=json.loads((prior/"submitted-input.json").read_bytes())
report={"schema":"hepta.runtime.codex-original-project-gate-http-only.v1","status":"HOLD","prior_complete_gates_retained":True,"source_revision":"7c-http-only-fixture-pending","actual_provider_admitted":False,"product_model_requests":0,"product_input_count_requests":0,"test_threads":8,"expected_project_tests":402,"original_gate_budget_seconds":1800,"original_test_deadline_seconds":60,"original_test_retry_count":1,"cleanup_seconds":3,"source_changed":False,"formatter_repeated":False,"formatter_dependency":"stage7b-namespace-controls-v2/original-complete-formatter","test_assertions_disabled":False,"plugins_disabled":False,"user_global_config_modified":False,"steps":[]}
started=time.monotonic_ns()
def sha(b):return hashlib.sha256(b).hexdigest()
def required(c,m):
 if not c:raise ValueError(m)
def save():
 report["elapsed_ns"]=time.monotonic_ns()-started
 (out/"REPORT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
env={k:v for k,v in os.environ.items() if k in {"HOME","USER","LOGNAME","LANG","LC_ALL","LC_CTYPE","TMPDIR","TERM","XDG_CACHE_HOME","RUSTUP_HOME","CARGO_HOME"}}
env.update(PATH="/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/public-build-tools-v1/uv-prefix/bin:/home/qian-qi/.cargo/bin:/home/qian-qi/.local/bin:/usr/local/bin:/usr/bin:/bin",GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL="/dev/null",GIT_TERMINAL_PROMPT="0",GIT_NO_REPLACE_OBJECTS="1",CARGO_TARGET_DIR=str(base/"cargo-target"),CARGO_BUILD_JOBS="8",PYTHONDONTWRITEBYTECODE="1",RUST_BACKTRACE="0",CARGO_INCREMENTAL="0")
locks=[(base/name).open("a+b") for name in ("stage7b-namespace-build.lock","resume-diagnostic-v1.lock")]
before=None;fixture=None;owned=None
def inventory(source):
 rows=[]
 listing=subprocess.run(["/usr/bin/git","ls-tree","-r","-z","HEAD"],cwd=source,env=env,capture_output=True,check=True,timeout=30).stdout
 originals={}
 for item in listing.split(b"\0"):
  if not item: continue
  meta,name=item.split(b"\t",1);mode,kind,blob=meta.decode().split()
  required(kind=="blob","unexpected source kind");originals[name.decode()]=(mode,blob)
 required(len(originals)==5389,"upstream source incomplete")
 paths=set(originals)|set(x["path"] for x in payload["manifest"]["files"])
 untracked=subprocess.run(["/usr/bin/git","ls-files","--others","--exclude-standard","-z"],cwd=source,env=env,capture_output=True,check=True,timeout=30).stdout
 required({x.decode() for x in untracked.split(b"\0") if x}==paths-set(originals),"unregistered source path")
 for path in sorted(paths):
  p=source/path;st=p.lstat()
  mode=originals.get(path,("100644",None))[0]
  if mode=="120000":
   required(stat.S_ISLNK(st.st_mode) and p.resolve().is_relative_to(source),"changed source link")
   raw=os.readlink(p).encode()
  else:
   required(stat.S_ISREG(st.st_mode) and st.st_nlink==1,"source is not one ordinary file")
   required(bool(st.st_mode&0o111)==(mode=="100755"),"source executable mode changed")
   raw=p.read_bytes()
  blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
  if path not in {x["path"] for x in payload["manifest"]["files"]}|{"codex-rs/exec/tests/suite/resume.rs"}:
   required(blob==originals[path][1],"unrelated upstream source differs: "+path)
  rows.append({"path":path,"mode":mode,"bytes":len(raw),"sha256":sha(raw),"blob":blob})
 return rows
try:
 for lock in locks:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
 single_path=base/"stage7c-http-only-build-and-single-v1/REPORT.json";single_raw=single_path.read_bytes()
 required(sha(single_raw)=="4ec181a5aff05f7b91a029f19fc0857b44bf0ef6c0b24b782621e27b461d9c3a","actual HTTP-only single-test evidence differs")
 single=json.loads(single_raw)
 required(single["status"]=="ORIGINAL_SINGLE_TEST_AND_HTTP_METADATA_PASS_COMPLETE_GATE_PENDING" and single["source_before_after_equal"],"HTTP-only target test has not passed")
 required(len(single["http_observations"])==5 and all(x["phase"]==i and x["websocket_upgrades"]==i and x["http_posts"]==i for i,x in enumerate(single["http_observations"],1)),"actual five CLI handshake/SSE counts differ")
 report["http_fixture_single_dependency"]={"path":str(single_path),"bytes":len(single_raw),"sha256":sha(single_raw),"observations":single["http_observations"],"built_images":single["built_images"]}
 report["fixture_delta_path"]="codex-rs/exec/tests/suite/resume.rs"
 report["fixture_candidate_sha256"]="0d0a8365d3fe523bf85da903a2dc8fa08138fb2eafb03c32ef668e9db57cdc4e"
 fixture_path=base/"stage7b-original-resume-local-git-fixture-v2/REPORT.json";fr=fixture_path.read_bytes()
 required(sha(fr)=="389008862bf94858a167e14ff45b70e9cd7ccb12887dfa80dc0e6f6483d45a4b","single original-test fixture report differs")
 fv=json.loads(fr);required(fv["status"]=="LOCAL_GIT_FIXTURE_SINGLE_TEST_PASS_ORIGINAL_GATE_HOLD" and fv["original_inputs_unchanged"] and fv["fixture_transport_refusal"],"no successful real fixture dependency")
 fixture=fv["fixture"];config=pathlib.Path(fixture["config"]["path"]);cfg=config.read_bytes();required(len(cfg)==fixture["config"]["bytes"] and sha(cfg)==fixture["config"]["sha256"],"fixture Git config changed")
 report["fixture_dependency"]={"path":str(fixture_path),"bytes":len(fr),"sha256":sha(fr),"fixture":fixture}
 report["original_full_gate_report"]={"path":str(prior/"report.json"),"bytes":(prior/"report.json").stat().st_size,"sha256":sha((prior/"report.json").read_bytes()),"status":"HOLD"}
 required(report["original_full_gate_report"]["sha256"]=="4b961b95b4e5f3bfc6aabdc71e03e2e09eb2a9ec82d24bc1499af3628b5e793a","original failed gate changed")
 spec=importlib.util.spec_from_file_location("original_gate_owned",prior/"observer-tools/hia_maintenance_adapter.py");owned=importlib.util.module_from_spec(spec);spec.loader.exec_module(owned)
 before=inventory(source);expected_raw=(base/"stage7c-resume-http-only-v3/source-before.json").read_bytes();required(sha(expected_raw)=="d72b5ece79a9d64c2807a2e8e298b9ae21df3773409acf2b73bb0c41ed99dcff","HTTP candidate source snapshot changed");expected=json.loads(expected_raw);required(before==expected,"source changed since exact HTTP-only fixture custody")
 pre=(json.dumps(before,sort_keys=True)+"\n").encode();(out/"source-before.json").write_bytes(pre);report["source_before"]={"bytes":len(pre),"sha256":sha(pre),"members":len(before)}
 trace=out/"git-trace2.jsonl";env.update(GIT_CONFIG_GLOBAL=str(config),GIT_TRACE2_EVENT=str(trace))
 report["environment_delta"]={"GIT_CONFIG_GLOBAL":{"original":"/dev/null","new":str(config)},"GIT_TRACE2_EVENT":{"original":None,"new":str(trace)}}
 # Actual Git byte checks precede the unchanged project gate.
 for i,(name,pin) in enumerate(fixture["members"].items()):
  argv=["/usr/bin/git","--git-dir",fixture["remote"],"show",fixture["head"]+":"+name]
  receipt,stdout,stderr=owned.run_owned(argv,cwd=out,stdin=b"",output=out/("fixture-member-"+str(i)),timeout_s=30,cleanup_s=3,memory_bytes=16<<30,maximum_output=4<<30,env=env)
  report["steps"].append({"phase":"fixture-member-"+str(i),"call":receipt});save()
  required(receipt["status"]=="RETURNED" and receipt["returncode"]==0 and receipt["termination_confirmed"] and not stderr and len(stdout)==pin["bytes"] and sha(stdout)==pin["sha256"],"fixture native Git object changed")
 argv=["/home/qian-qi/.cargo/bin/just","test","-p","codex-api","-p","codex-model-provider","-p","codex-exec","--features","codex-exec/maintenance-inspection","--locked","--test-threads=8"]
 report["argv"]=argv;save()
 receipt,stdout,stderr=owned.run_owned(argv,cwd=source/"codex-rs",stdin=b"",output=out/"original-project-tests",timeout_s=1800,cleanup_s=3,memory_bytes=16<<30,maximum_output=4<<30,env=env)
 report["steps"].append({"phase":"original-project-tests","call":receipt});save()
 report["original_project_call"]={"status":receipt["status"],"returncode":receipt.get("returncode"),"termination_confirmed":receipt["termination_confirmed"],"wall_ns":receipt["wall_ns"],"stderr":{"bytes":len(stderr),"sha256":sha(stderr)}}
 after=inventory(source);post=(json.dumps(after,sort_keys=True)+"\n").encode();(out/"source-after.json").write_bytes(post);report["source_after"]={"bytes":len(post),"sha256":sha(post),"members":len(after)};report["source_before_after_equal"]=before==after
 required(before==after,"source changed during original project gate")
 required(receipt["status"]=="RETURNED" and receipt["returncode"]==0 and receipt["termination_confirmed"],"original project gate failed; all original outputs retained")
 text=stderr.decode()
 required("402 tests run" in text and "402 passed" in text and "0 skipped" in text,"complete original test count is not demonstrated")
 report["test_stderr_tail"]=text[-3000:];report["status"]="PASS_ORIGINAL_402_PROJECT_GATE_WITH_EXPLICIT_LOCAL_GIT_AND_HTTP_FIXTURES"
except BaseException as e:report["error"]={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
finally:
 try:
  if before is not None and "source_after" not in report:
   after=inventory(source);post=(json.dumps(after,sort_keys=True)+"\n").encode();(out/"source-after.json").write_bytes(post);report["source_after"]={"bytes":len(post),"sha256":sha(post),"members":len(after)};report["source_before_after_equal"]=before==after
  if fixture is not None:
   config=pathlib.Path(fixture["config"]["path"]);required(sha(config.read_bytes())==fixture["config"]["sha256"],"fixture config changed")
  trace=out/"git-trace2.jsonl"
  if trace.exists():
   b=trace.read_bytes();report["git_trace"]={"path":str(trace),"bytes":len(b),"sha256":sha(b)}
 except BaseException as e:
  report["status"]="HOLD";report["postcheck_error"]={"type":type(e).__name__,"message":str(e)}
 save();raw=(out/"REPORT.json").read_bytes();print(json.dumps({"status":report["status"],"report":str(out/"REPORT.json"),"bytes":len(raw),"sha256":sha(raw),"error":report.get("error"),"postcheck_error":report.get("postcheck_error"),"original_project_call":report.get("original_project_call"),"source_before_after_equal":report.get("source_before_after_equal")},sort_keys=True),flush=True)
 for lock in locks:fcntl.flock(lock,fcntl.LOCK_UN);lock.close()
sys.exit(0 if report["status"]=="PASS_ORIGINAL_402_PROJECT_GATE_WITH_EXPLICIT_LOCAL_GIT_AND_HTTP_FIXTURES" else 1)
