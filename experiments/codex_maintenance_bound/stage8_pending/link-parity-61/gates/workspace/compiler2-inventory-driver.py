import concurrent.futures,fcntl,hashlib,importlib.util,json,os,pathlib,re,stat,sys,time,tomllib,traceback,xml.etree.ElementTree as ET
os.umask(0o077)
base=pathlib.Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1")
root=base/"stage8-frozen-maintenance-tools-v1";source=root/"source"
payload=json.loads(sys.stdin.read());phase=payload["phase"]
if phase!="workspace_inventory":raise ValueError("same-source complete workspace inventory capture only")
out=root/"original-workspace-nextest-inventory-source61-compiler2-v2";out.mkdir(mode=0o700,exist_ok=False)
r={"schema":"hepta.runtime.codex-development-original-workspace-inventory.v1","full_project_qualification":False,"frozen_maintenance_experiment_changed":False,"status":"HOLD","phase":phase,"model_requests":0,"input_count_requests":0,"work_seconds":1800,"cleanup_seconds":3,"test_threads":8,"original_prior_failed_runs_retained":True,"source_parent_changed":False,"calls":[]}
start=time.monotonic_ns();locks=[];rows=None;snap=None;auxrows=None;auxraw=None;before=False;fixture=None
junit_rel="codex-rs/target/nextest/local/junit.xml"
REQUIRED_CASES=[{"package":"codex-core","name":"tools::runtimes::shell::unix_escalation::tests::denied_reads_keep_granular_sandbox_rejection_for_escalation"},{"package":"codex-core","name":"tools::runtimes::shell::unix_escalation::tests::denied_reads_keep_prefix_rule_allow_inside_sandbox"},{"package":"codex-core::all","name":"suite::skill_approval::shell_zsh_fork_skill_scripts_ignore_declared_permissions"},{"package":"codex-core::all","name":"suite::unified_exec_zsh_fork_approvals::unified_exec_zsh_fork_parent_approval_escalates_intercepted_exec"},{"package":"codex-core::all","name":"suite::unified_exec_zsh_fork_approvals::unified_exec_zsh_fork_parent_approval_keeps_explicit_prompt_rule"},{"package":"codex-core::all","name":"suite::unified_exec_zsh_fork_approvals::unified_exec_zsh_fork_parent_approval_preserves_denied_reads"},{"package":"codex-core","name":"image_preparation::tests::detail_policies_apply_the_expected_budgets"}]
def sha(b):return hashlib.sha256(b).hexdigest()
def need(ok,msg):
 if not ok:raise ValueError(msg)
def save():
 r["elapsed_ns"]=time.monotonic_ns()-start;(out/"REPORT.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
def ident(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def read_source(row):
 p=source/row["path"];b=p.lstat()
 if row["mode"]=="120000":
  need(stat.S_ISLNK(b.st_mode) and p.resolve(strict=True).is_relative_to(source),"source link escaped");raw=os.readlink(p).encode()
 else:
  need(stat.S_ISREG(b.st_mode) and b.st_nlink==1 and b.st_uid==os.getuid() and bool(b.st_mode&0o111)==(row["mode"]=="100755"),"source inode/mode changed");raw=p.read_bytes()
 need(ident(b)==ident(p.lstat()) and len(raw)==row["bytes"] and sha(raw)==row["sha256"],"source bytes changed: "+row["path"])
 need(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==row["blob"],"source Git blob changed")
 return row
def read_aux(row):
 p=source/row["path"];b=p.lstat();need(ident(b)==row["identity"],"formatter auxiliary inode changed")
 if row["kind"]=="symlink":need(stat.S_ISLNK(b.st_mode),"auxiliary link changed");raw=os.readlink(p).encode()
 else:need(row["kind"]=="regular" and stat.S_ISREG(b.st_mode),"auxiliary kind changed");raw=p.read_bytes()
 need(ident(b)==ident(p.lstat()) and len(raw)==row["bytes"] and sha(raw)==row["sha256"],"formatter auxiliary bytes changed")
 return row
def snapshot():
 actual=set()
 for directory,dirs,names in os.walk(source,topdown=True,followlinks=False):
  p=pathlib.Path(directory)
  if p==source:dirs[:]=[n for n in dirs if n!=".git"]
  for name in list(dirs):
   q=p/name
   if q.is_symlink():actual.add(q.relative_to(source).as_posix());dirs.remove(name)
  actual.update((p/n).relative_to(source).as_posix() for n in names)
 expected={x["path"] for x in rows}|{x["path"] for x in auxrows}
 need(actual in (expected,expected|{junit_rel}),"unregistered physical source/auxiliary member")
 with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:need(list(pool.map(read_source,rows))==rows,"incomplete source readback")
 with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:need(list(pool.map(read_aux,auxrows))==auxrows,"incomplete formatter auxiliary readback")
 return snap
env={k:v for k,v in os.environ.items() if k in {"HOME","USER","LOGNAME","LANG","LC_ALL","LC_CTYPE","TMPDIR","TERM","XDG_CACHE_HOME","RUSTUP_HOME","CARGO_HOME"}}
env.update(PATH="/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/public-build-tools-v1/uv-prefix/bin:/home/qian-qi/.cargo/bin:/home/qian-qi/.local/bin:/usr/local/bin:/usr/bin:/bin",GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL="/dev/null",GIT_TERMINAL_PROMPT="0",GIT_NO_REPLACE_OBJECTS="1",PYTHONDONTWRITEBYTECODE="1",CARGO_TARGET_DIR=str(base/"cargo-target"),CARGO_BUILD_JOBS="2",RUST_BACKTRACE="0",CARGO_INCREMENTAL="0")
def junit_copy():
 p=source/junit_rel
 if not p.exists():return None
 b=p.lstat();need(stat.S_ISREG(b.st_mode) and b.st_nlink==1 and b.st_uid==os.getuid() and b.st_size<=64<<20 and p.resolve()==p,"JUnit inode differs")
 raw=p.read_bytes();need(ident(b)==ident(p.lstat()) and len(raw)==b.st_size,"JUnit changed during capture")
 need(b"<!DOCTYPE" not in raw and b"<!ENTITY" not in raw,"JUnit declarations unsupported")
 (out/"complete-original-junit.xml").write_bytes(raw)
 x=ET.fromstring(raw);need(x.tag=="testsuites","JUnit root differs")
 cases=x.findall("./testsuite/testcase")
 return {"path":str(p),"bytes":len(raw),"sha256":sha(raw),"uuid":x.get("uuid"),"tests":x.get("tests"),"failures":x.get("failures"),"errors":x.get("errors"),"cases":[{"classname":c.get("classname"),"name":c.get("name"),"time":c.get("time"),"failed":c.find("failure") is not None,"error":c.find("error") is not None,"skipped":c.find("skipped") is not None} for c in cases]}
try:
 for name in ("stage7b-namespace-build.lock","resume-diagnostic-v1.lock"):
  f=(base/name).open("a+b");fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB);locks.append(f)
 bindingpath=root/"complete-source-binding-61-v1/REPORT.json";bindingraw=bindingpath.read_bytes();binding=json.loads(bindingraw)
 need(sha(bindingraw)=="a5fe861ad1f66aec4b373f95f0ccc5df21af8e33021041677b126cd40485d02a" and binding["status"]=="PASS_COMPLETE_NORMAL_SOURCE_BINDING_PENDING_FULL_PROJECTS_AND_CLI" and binding["normal_forward_and_reverse_checks"] and binding["candidate_members"]==5412 and binding["changed_members"]==61,"complete reviewed source closure differs")
 r["current_complete_source_binding"]={"path":str(bindingpath),"bytes":len(bindingraw),"sha256":sha(bindingraw)}
 lp=root/"original-linux-sandbox-full-project-gate-v1/REPORT.json";lb=lp.read_bytes();lv=json.loads(lb)
 need(sha(lb)=="a03b63d79f12c6756365a9b4823bb361021fe4f3eefddb837691ee05f8a65a26" and lv["status"]=="PASS_COMPLETE_LINUX_SANDBOX_PROJECT_FIVE_ORIGINAL_PROJECTS_PENDING" and lv["source_before_after_equal"],"Linux project predecessor differs")
 r["historical_source59_linux_predecessor_not_inherited"]={"path":str(lp),"bytes":len(lb),"sha256":sha(lb)}

 snap=(root/"original-link-parity-fixtures-apply-v1/source-after.json").read_bytes()
 need(sha(snap)=="ad45591b8ec7b7171bb24b71c5e9e7ad11b0cd8ded113fa6b0c195d29ca2dd70"==binding["source_manifest_sha256"],"reviewed complete source differs")
 rows=json.loads(snap);need(len(rows)==5412,"registered source set incomplete")
 fmtraw=(root/"format-v1/REPORT.json").read_bytes();fmt=json.loads(fmtraw)
 need(sha(fmtraw)=="55bb4e355dfc1416693d8fc275fa31b0f94f3fde0a10933cff0110aa7f95c8e9" and fmt["status"]=="PASS_ORIGINAL_COMPLETE_FORMATTER_SOURCE_CLOSED_NATIVE_TESTS_PENDING","formatter dependency incomplete")
 auxraw=(root/"format-v1/formatter-auxiliary.json").read_bytes();need(sha(auxraw)==fmt["formatter_auxiliary_sha256"],"formatter auxiliary manifest differs")
 auxrows=json.loads(auxraw);need(len(auxrows)==86,"formatter auxiliary inventory differs")
 prior=root/"original-five-projects-source61-gate-v1/REPORT.json";pr=prior.read_bytes();pv=json.loads(pr)
 need(sha(pr)=="2723d3fef503260b0c30dabc3970dd4c1579818b742f992cf12a036ac735980c" and pv["status"]=="PASS_COMPLETE_ORIGINAL_FIVE_PROJECTS_SOURCE61_CLI_AND_WORKSPACE_PENDING" and pv["full_project_qualification"] is True and pv["source_before_sha256"]==pv["source_after_sha256"]==sha(snap),"same-source complete original five projects are not qualified")
 r["prior_gate"]={"path":str(prior),"bytes":len(pr),"sha256":sha(pr),"original_retry_retained":True}
 inspection=root/"original-cli-inspection-source61-v1/cells/task-00-ordinary/inspection-report.json";ir=inspection.read_bytes();iv=json.loads(ir)
 need(sha(ir)=="0f1950c47e27e623484ab8d64ef0378bd789aee18f69a9254e7a3cfe0133877c" and iv["status"]=="CAPTURED_NO_MODEL" and iv["input_count_requests"]==iv["generation_requests"]==0 and iv["provider_admitted"] is False,"actual source61 namespace request inspection changed")
 r["actual_cli_inspection"]={"path":str(inspection),"bytes":len(ir),"sha256":sha(ir),"provider_qualification":False}
 justfile=(source/"justfile").read_bytes()
 need(hashlib.sha1(b"blob "+str(len(justfile)).encode()+b"\0"+justfile).hexdigest()=="d4a0e6566c6782a72ea1f4e86e3f45650b148c94","original complete-suite recipe changed")
 r["complete_workspace_recipe"]={"path":str(source/"justfile"),"sha256":sha(justfile),"git_blob":"d4a0e6566c6782a72ea1f4e86e3f45650b148c94","test_command":["/home/qian-qi/.cargo/bin/just","test","--features","codex-exec/maintenance-inspection","--locked","--test-threads=8"],"package_or_case_filter":False}
 original_failed=root/"original-workspace-nextest-inventory-source61-v1/REPORT.json"
 original_failed_raw=original_failed.read_bytes()
 need(sha(original_failed_raw)=="0032f864b5a016257680dbb5062d45ce3e757251b698e3b88b79382498cee11b","original workspace timeout evidence changed")
 original_failed_value=json.loads(original_failed_raw)
 original_failed_call=original_failed_value["inventory_receipt"]
 need(original_failed_value["status"]=="HOLD" and original_failed_value["source_before_after_equal"] is True
      and original_failed_value["source_after_sha256"]=="ad45591b8ec7b7171bb24b71c5e9e7ad11b0cd8ded113fa6b0c195d29ca2dd70"
      and original_failed_call["status"]=="HOLD" and original_failed_call["timeout_s"]==1800
      and original_failed_call["termination_confirmed"] is True
      and original_failed_call["owned_descendants"]["remaining_pids"]==[],"original failure identity or cleanup differs")
 r["compiler_schedule_control"]={"original_build_jobs":8,"current_build_jobs":2,"test_threads":8,
   "reason":"original complete workspace construction reached actual 16-GiB memory.max repeatedly before its unchanged 1800-second deadline",
   "original_report":{"path":str(original_failed),"bytes":len(original_failed_raw),"sha256":sha(original_failed_raw)},
   "original_failed_job":"1a23e437bf1-e37d-6c45","original_owned_wall_ns":original_failed_call["wall_ns"],
   "original_work_ns":original_failed_call["work_end_monotonic_ns"]-original_failed_call["start_monotonic_ns"],
   "original_cleanup_ns":original_failed_call["cleanup_wall_ns"],
   "original_full_observer_ns":original_failed_value["elapsed_ns"],
   "original_peak_bytes":original_failed_call["resource_after"]["memory_peak"],
   "original_memory_max_events":original_failed_call["resource_after"]["memory_events"]["max"],
   "existing_cargo_target":str(base/"cargo-target"),"existing_build_cache_retained":True,
   "cold_build_qualification":False,"isolated_speedup_claim":False,
   "source_or_nextest_budget_changed":False,"original_failure_rewritten":False}
 r["source_before_sha256"]=sha(snapshot());(out/"source-before.json").write_bytes(snap);(out/"formatter-auxiliary-before.json").write_bytes(auxraw);before=True
 config=(source/"codex-rs/.config/nextest.toml").read_bytes();nc=tomllib.loads(config.decode());r["nextest_configuration"]={"bytes":len(config),"sha256":sha(config),"profile":nc.get("profile",{})}
 old=source/junit_rel
 if old.exists():
  raw=old.read_bytes();(out/"prior-original-junit.xml").write_bytes(raw);r["prior_junit"]={"bytes":len(raw),"sha256":sha(raw)}
 helper=base/"stage7b-namespace-controls-v2/observer-tools/hia_maintenance_adapter.py"
 need(sha(helper.read_bytes())=="6ad95dc192748a0fa5909e1e1e004aa0f04bc9647fa9ac422558cc255a9749ad","owned helper changed")
 spec=importlib.util.spec_from_file_location("stage8_gate_owner",helper);owned=importlib.util.module_from_spec(spec);spec.loader.exec_module(owned)
 fp=base/"stage7b-original-resume-local-git-fixture-v2/REPORT.json";fr=fp.read_bytes();need(sha(fr)=="389008862bf94858a167e14ff45b70e9cd7ccb12887dfa80dc0e6f6483d45a4b","original offline public Git fixture changed")
 fv=json.loads(fr);need(fv["status"]=="LOCAL_GIT_FIXTURE_SINGLE_TEST_PASS_ORIGINAL_GATE_HOLD" and fv["original_inputs_unchanged"] and fv["fixture_transport_refusal"],"fixture authority missing")
 fixture=fv["fixture"];fc=pathlib.Path(fixture["config"]["path"]);fraw=fc.read_bytes();need(len(fraw)==fixture["config"]["bytes"] and sha(fraw)==fixture["config"]["sha256"],"offline fixture config changed")
 env["GIT_CONFIG_GLOBAL"]=str(fc);env["GIT_TRACE2_EVENT"]=str(out/"git-trace2.jsonl")
 r["public_offline_git_fixture"]={"report":str(fp),"report_sha256":sha(fr),"fixture":fixture}
 for i,(name,pin) in enumerate(fixture["members"].items()):
  rec,o,e=owned.run_owned(["/usr/bin/git","--git-dir",fixture["remote"],"show",fixture["head"]+":"+name],cwd=out,stdin=b"",output=out/("fixture-"+str(i)),timeout_s=30,cleanup_s=3,memory_bytes=16<<30,maximum_output=4<<30,env=env)
  r["calls"].append({"label":"fixture-"+str(i),"receipt":rec});save()
  need(rec["status"]=="RETURNED" and rec["returncode"]==0 and rec["termination_confirmed"] and not e and len(o)==pin["bytes"] and sha(o)==pin["sha256"],"offline public fixture bytes changed")
 legacy_owned=owned
 development_root=root/"development-observer-v2"
 preparation=(development_root/"REPORT.json").read_bytes()
 need(sha(preparation)=="104cbb8f36f91913a5e322ba1788de8b93f1f7f865f75393dfd0502889ed37a0","development observer source capture differs")
 dp=json.loads(preparation)
 need(dp["source_commit"]=="f7c04438094e0b20b020247f3900e20fe4f3a62d" and dp["upstream_native_cases_executed"]==0 and dp["parser_controls"]["tests_run"]==3 and dp["parser_controls"]["failures"]==dp["parser_controls"]["errors"]==dp["parser_controls"]["skips"]==0,"development source checkpoint differs")
 for row in dp["files"]:
  p=pathlib.Path(row["path"]);before_file=p.lstat();raw=p.read_bytes()
  need(stat.S_ISREG(before_file.st_mode) and before_file.st_nlink==1 and before_file.st_uid==os.getuid() and stat.S_IMODE(before_file.st_mode)==0o400 and ident(before_file)==ident(p.lstat()) and len(raw)==row["bytes"] and sha(raw)==row["sha256"],"development observer source custody differs")
  need(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==row["blob"],"development observer Git blob differs")
 ds=importlib.util.spec_from_file_location("stage8_development_owner",development_root/"development_owned.py")
 development=importlib.util.module_from_spec(ds);ds.loader.exec_module(development)
 unit=development.resources.owned_unit_name()
 control_env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","XDG_RUNTIME_DIR":"/run/user/"+str(os.getuid()),"PYTHONDONTWRITEBYTECODE":"1"}
 runtime_path=pathlib.Path(control_env["XDG_RUNTIME_DIR"]);runtime_stat=runtime_path.lstat()
 need(stat.S_ISDIR(runtime_stat.st_mode) and runtime_stat.st_uid==os.getuid() and not runtime_stat.st_mode&0o022 and runtime_path.resolve()==runtime_path,"actual user systemd runtime directory differs")
 show=["/usr/bin/systemctl","--user","show",unit,"-p","Id","-p","MainPID","-p","ControlGroup","-p","ActiveState","-p","MemoryMax","-p","MemorySwapMax"]
 def resource_call(label,args):
  rr,oo,ee=legacy_owned.run_owned(args,cwd=out,stdin=b"",output=out/label,timeout_s=30,cleanup_s=3,memory_bytes=16<<30,maximum_output=4<<30,env=control_env)
  r["calls"].append({"label":label,"receipt":rr});save()
  need(rr["status"]=="RETURNED" and rr["returncode"]==0 and rr["termination_confirmed"] and not ee,"actual resource setup command failed")
  return oo
 before_props=development.resources.systemd_properties(resource_call("actual-unit-before",show))
 need(before_props.get("Id")==unit and before_props.get("MemoryMax")==str(16<<30) and before_props.get("ControlGroup")==development.resources._cgroup()[1],"actual requested H unit memory cap is absent")
 if (development.resources._cgroup()[2]/"memory.swap.max").exists():
  resource_call("actual-own-unit-swap-zero",["/usr/bin/systemctl","--user","set-property","--runtime",unit,"MemorySwapMax=0"])
 after_props=development.resources.systemd_properties(resource_call("actual-unit-after",show))
 r["development_profile"]=development.configure(helper,after_props)
 r["development_profile"]["before_systemd_properties"]=before_props
 r["development_source_capture"]={"path":str(development_root/"REPORT.json"),"bytes":len(preparation),"sha256":sha(preparation),"source_commit":dp["source_commit"],"files":dp["files"]}
 r["original_failed_resource_and_cleanup_parent_reports"]={"address_space":"85f5baf46424224c788f265fc099b4ca6f6852a324d839656240a9d2f68e0e69","adopted_children":"926e884b734dd4c8e0085c7fd5cfa7c82fc43743f42726f6ba86f09972f51604"}
 private_tmp=pathlib.Path("/var/tmp/hia-p1-ws-list-61-2c4ada-v2")
 for ancestor in (private_tmp.parent,*private_tmp.parent.parents):
  need(not (ancestor/".git").exists() and not (ancestor/".codex").exists(),"temporary fixture has a Git/config ancestor")
 private_tmp.mkdir(mode=0o700,exist_ok=False)
 ts=private_tmp.lstat();need(ts.st_uid==os.getuid() and stat.S_IMODE(ts.st_mode)==0o700 and private_tmp.resolve()==private_tmp,"private temporary root custody differs")
 r["environment_changes"]={"before":{k:env.get(k) for k in ("TMPDIR","LANG","LC_ALL","LC_CTYPE")},"after":{"TMPDIR":str(private_tmp),"LANG":"C","LC_ALL":"C","LC_CTYPE":"C"},"scope":"previous independently proven test fixture corrections; production user configuration untouched"}
 env.update(r["environment_changes"]["after"])
 owned=development

 env.update(NEXTEST_PROFILE="local",RUST_MIN_STACK="8388608")
 argv=["/home/qian-qi/.cargo/bin/cargo","nextest","list"]
 argv+=["--features","codex-exec/maintenance-inspection","--locked","--message-format","json"]
 r["argv"]=argv;r["test_execution"]=False;r["live_provider_ignored_tests_executed"]=False;save()
 rec,o,e=owned.run_owned(argv,cwd=source/"codex-rs",stdin=b"",output=out/"nextest-list",timeout_s=1800,cleanup_s=3,memory_bytes=16<<30,maximum_output=4<<30,env=env)
 r["calls"].append({"label":"nextest-list","receipt":rec});r["inventory_receipt"]=rec;r["inventory_stdout"]={"bytes":len(o),"sha256":sha(o)};r["inventory_stderr"]={"bytes":len(e),"sha256":sha(e)}
 need(rec["status"]=="RETURNED" and rec["returncode"]==0 and rec["termination_confirmed"],"same-source original nextest enumeration failed")
 inventory=json.loads(o);need(type(inventory) is dict,"enumeration is not a JSON object")
 (out/"complete-original-nextest-list.json").write_bytes(o)
 r["inventory_top_level_keys"]=list(inventory);r["test_count"]=inventory.get("test-count")
 summaries=[]
 suites=inventory.get("rust-suites")
 if isinstance(suites,dict):
  for suite_id,suite in suites.items():
   row={"suite_id":suite_id,"keys":list(suite),"package_name":suite.get("package-name"),"binary":suite.get("binary"),"binary_id":suite.get("binary-id"),"status":suite.get("status")}
   cases=suite.get("testcases")
   if isinstance(cases,dict):
    row["testcase_count"]=len(cases)
    row["case_field_sets"]=sorted({tuple(sorted(c)) for c in cases.values() if isinstance(c,dict)})
    row["first_case"]=next(iter(cases.items()),None)
    row["ignored_cases"]={n:c for n,c in cases.items() if c.get("ignored") is True}
   summaries.append(row)
 r["suite_summaries"]=summaries
 after=snapshot();(out/"source-after.json").write_bytes(after);r["source_after_sha256"]=sha(after);r["source_before_after_equal"]=after==snap
 (out/"formatter-auxiliary-after.json").write_bytes(auxraw);r["formatter_auxiliary_before_after_equal"]=True
 need(sha(config)=="e9aa471a55fea0dc59df110a7bba7d20560097b8d22c5d48f54f9fc2b9e03614","nextest configuration changed")
 r["status"]="PASS_ORIGINAL_WORKSPACE_ENUMERATION_CAPTURED_NOT_TEST_QUALIFICATION";save()

except BaseException as e:r["error"]={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
finally:
 if before and "source_after_sha256" not in r:
  try:
   after=snapshot();(out/"source-after.json").write_bytes(after);r["source_after_sha256"]=sha(after);r["source_before_after_equal"]=after==snap;r["formatter_auxiliary_before_after_equal"]=True
  except BaseException as e:r["postcheck_error"]={"type":type(e).__name__,"message":str(e)}
 if fixture is not None:
  try:need(sha(pathlib.Path(fixture["config"]["path"]).read_bytes())==fixture["config"]["sha256"],"offline fixture mutated")
  except BaseException as e:r["status"]="HOLD";r["fixture_postcheck_error"]={"type":type(e).__name__,"message":str(e)}
 save()
 for f in locks:fcntl.flock(f,fcntl.LOCK_UN);f.close()
raw=(out/"REPORT.json").read_bytes()
print(json.dumps({"status":r["status"],"report":str(out/"REPORT.json"),"bytes":len(raw),"sha256":sha(raw),"error":r.get("error"),"postcheck_error":r.get("postcheck_error"),"test_count":r.get("test_count"),"suite_count":len(r.get("suite_summaries",[])),"inventory_stdout":r.get("inventory_stdout")},sort_keys=True),flush=True)
sys.exit(0 if r["status"].startswith("PASS_") else 1)
