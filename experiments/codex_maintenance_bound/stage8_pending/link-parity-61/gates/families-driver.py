import concurrent.futures,fcntl,hashlib,importlib.util,json,os,pathlib,re,stat,sys,time,tomllib,traceback,xml.etree.ElementTree as ET
os.umask(0o077)
base=pathlib.Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1")
root=base/"stage8-frozen-maintenance-tools-v1";source=root/"source"
payload=json.loads(sys.stdin.read());phase=payload["phase"]
if phase!="scope":raise ValueError("targeted complete link/parity fixture families only")
out=root/"original-link-parity-complete-families-source61-gate-v1";out.mkdir(mode=0o700,exist_ok=False)
r={"schema":"hepta.runtime.codex-development-original-link-parity-family-gate.v1","full_project_qualification":False,"frozen_maintenance_experiment_changed":False,"status":"HOLD","phase":phase,"model_requests":0,"input_count_requests":0,"work_seconds":1800,"cleanup_seconds":3,"test_threads":8,"original_prior_failed_runs_retained":True,"source_parent_changed":True,"calls":[]}
start=time.monotonic_ns();locks=[];rows=None;snap=None;auxrows=None;auxraw=None;before=False;fixture=None
junit_rel="codex-rs/target/nextest/local/junit.xml"
REQUIRED_CASES=[{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_aggregates_diff_across_multiple_tool_calls"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_aggregates_diff_preserves_success_after_failure"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_change_context_disambiguates_target"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_clears_aggregated_diff_after_inexact_delta"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_cli_add_overwrites_existing_file"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_cli_can_use_shell_command_output_as_patch_input"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_cli_delete_directory_reports_verification_error"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_cli_delete_missing_file_reports_error"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_cli_does_not_write_through_symlink_escape_outside_workspace"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_cli_end_of_file_anchor"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_cli_insert_only_hunk_modifies_file"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_cli_missing_second_chunk_context_rejected"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_cli_move_overwrites_existing_destination"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_cli_move_without_content_change_has_no_turn_diff"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_cli_moves_file_to_new_directory"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_cli_multiple_chunks"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_cli_multiple_operations_integration"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_cli_preserves_existing_hard_link_outside_workspace"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_cli_rejects_empty_patch"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_cli_rejects_invalid_hunk_header"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_cli_rejects_move_path_traversal_outside_workspace"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_cli_rejects_path_traversal_outside_workspace"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_cli_reports_missing_context"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_cli_reports_missing_target_file"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_cli_updates_file_appends_trailing_newline"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_cli_uses_codex_self_exe_with_linux_sandbox_helper_alias"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_cli_verification_failure_has_no_side_effects"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_custom_tool_streaming_emits_updated_changes"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_emits_turn_diff_event_with_unified_diff"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_shell_accepts_lenient_heredoc_wrapped_patch"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_shell_command_failure_propagates_error_and_skips_diff"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_shell_command_heredoc_with_cd_emits_turn_diff"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_shell_command_heredoc_with_cd_updates_relative_workdir"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_turn_diff_paths_stay_repo_relative_when_session_cwd_is_nested"},{"package":"codex-core::all","name":"suite::apply_patch_cli::apply_patch_turn_diff_tracks_local_and_remote_environment_paths"},{"package":"codex-core::all","name":"suite::apply_patch_cli::intercepted_apply_patch_verification_uses_local_sandbox"},{"package":"codex-core::all","name":"suite::compact_remote_parity::normalize_string_rewrites_dynamic_skill_instructions"},{"package":"codex-core::all","name":"suite::compact_remote_parity::normalize_string_rewrites_linux_temp_skill_paths"},{"package":"codex-core::all","name":"suite::compact_remote_parity::normalize_string_rewrites_shell_wall_times"},{"package":"codex-core::all","name":"suite::compact_remote_parity::normalize_string_rewrites_windows_temp_skill_paths"},{"package":"codex-core::all","name":"suite::compact_remote_parity::remote_compaction_parity_manual_hooks"},{"package":"codex-core::all","name":"suite::compact_remote_parity::remote_compaction_parity_manual_transcripts"},{"package":"codex-core::all","name":"suite::compact_remote_parity::remote_compaction_parity_mid_turn_auto"},{"package":"codex-core::all","name":"suite::compact_remote_parity::remote_compaction_parity_pre_turn_auto"},{"package":"codex-core::all","name":"suite::compact_remote_parity::remote_compaction_parity_v2_api_key_sends_service_tier_upgrade"}]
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
env.update(PATH="/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/public-build-tools-v1/uv-prefix/bin:/home/qian-qi/.cargo/bin:/home/qian-qi/.local/bin:/usr/local/bin:/usr/bin:/bin",GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL="/dev/null",GIT_TERMINAL_PROMPT="0",GIT_NO_REPLACE_OBJECTS="1",PYTHONDONTWRITEBYTECODE="1",CARGO_TARGET_DIR=str(base/"cargo-target"),CARGO_BUILD_JOBS="8",RUST_BACKTRACE="0",CARGO_INCREMENTAL="0")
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
 snap=(root/"original-link-parity-fixtures-apply-v1/source-after.json").read_bytes()
 need(sha(snap)=="ad45591b8ec7b7171bb24b71c5e9e7ad11b0cd8ded113fa6b0c195d29ca2dd70"==binding["source_manifest_sha256"],"reviewed complete source differs")
 rows=json.loads(snap);need(len(rows)==5412,"registered source set incomplete")
 fmtraw=(root/"format-v1/REPORT.json").read_bytes();fmt=json.loads(fmtraw)
 need(sha(fmtraw)=="55bb4e355dfc1416693d8fc275fa31b0f94f3fde0a10933cff0110aa7f95c8e9" and fmt["status"]=="PASS_ORIGINAL_COMPLETE_FORMATTER_SOURCE_CLOSED_NATIVE_TESTS_PENDING","formatter dependency incomplete")
 auxraw=(root/"format-v1/formatter-auxiliary.json").read_bytes();need(sha(auxraw)==fmt["formatter_auxiliary_sha256"],"formatter auxiliary manifest differs")
 auxrows=json.loads(auxraw);need(len(auxrows)==86,"formatter auxiliary inventory differs")
 if phase!="scope":
  prior=root/("original-scope-gate-v2" if phase=="projects" else "original-projects-gate-v2")/"REPORT.json";pr=prior.read_bytes();pv=json.loads(pr)
  need(pv["status"]=="PASS_ORIGINAL_"+("SCOPE" if phase=="projects" else "PROJECTS")+"_GATE" and pv["source_after_sha256"]==sha(snap),"earlier stage8 gate is incomplete or another source")
  r["prior_gate"]={"path":str(prior),"bytes":len(pr),"sha256":sha(pr)}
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
 private_tmp=pathlib.Path("/var/tmp/hia-p1-link-parity-61-2c4ada-v1")
 for ancestor in (private_tmp.parent,*private_tmp.parent.parents):
  need(not (ancestor/".git").exists() and not (ancestor/".codex").exists(),"temporary fixture has a Git/config ancestor")
 private_tmp.mkdir(mode=0o700,exist_ok=False)
 ts=private_tmp.lstat();need(ts.st_uid==os.getuid() and stat.S_IMODE(ts.st_mode)==0o700 and private_tmp.resolve()==private_tmp,"private temporary root custody differs")
 r["environment_changes"]={"before":{k:env.get(k) for k in ("TMPDIR","LANG","LC_ALL","LC_CTYPE")},"after":{"TMPDIR":str(private_tmp),"LANG":"C","LC_ALL":"C","LC_CTYPE":"C"},"scope":"previous independently proven test fixture corrections; production user configuration untouched"}
 env.update(r["environment_changes"]["after"])
 owned=development
 format_rec,format_o,format_e=owned.run_owned(["/home/qian-qi/.cargo/bin/just","fmt"],cwd=source/"codex-rs",stdin=b"",output=out/"original-format",timeout_s=1800,cleanup_s=3,memory_bytes=16<<30,maximum_output=4<<30,env=env)
 r["calls"].append({"label":"original-format","receipt":format_rec});r["format_receipt"]=format_rec;save()
 need(format_rec["status"]=="RETURNED" and format_rec["returncode"]==0 and format_rec["termination_confirmed"],"original just fmt failed")
 need(snapshot()==snap,"original formatter changed frozen reviewed source")
 r["normal_formatter_source_unchanged"]=True
 argv=["/home/qian-qi/.cargo/bin/just","test"]
 if phase=="workspace":argv+=["--workspace"]
 else:
  for name in ("codex-tools","codex-api","codex-model-provider","codex-core","codex-exec"):argv+=["-p",name]
 argv+=["--features","codex-exec/maintenance-inspection","--locked","--test-threads=8"]
 if phase=="scope":
  expression="test(/^suite::(apply_patch_cli|compact_remote_parity)::/)"
  argv+=["-E",expression,"--success-output","final"];r["intentional_selection"]=expression
 r["argv"]=argv;r["selected_source_defined_cases"]=REQUIRED_CASES;r["retained_previous_scope_report_sha256"]="35de760a8a5fc447194d66ae0fd45f22238d19109999b640c21fe113516f9e29";save()
 rec,o,e=owned.run_owned(argv,cwd=source/"codex-rs",stdin=b"",output=out/"original-tests",timeout_s=1800,cleanup_s=3,memory_bytes=16<<30,maximum_output=4<<30,env=env)
 r["calls"].append({"label":"original-tests","receipt":rec});r["test_receipt"]=rec;r["stdout"]={"bytes":len(o),"sha256":sha(o)};r["stderr"]={"bytes":len(e),"sha256":sha(e)};r["stderr_tail"]=e.decode("utf-8",errors="replace")[-12000:];save()
 r["junit"]=junit_copy();text=(o+b"\n"+e).decode("utf-8",errors="replace")
 r["summary_lines"]=[line for line in text.splitlines() if re.search(r"tests run|passed|failed|Summary|Nextest run ID|TIMEOUT|slow|SKIP",line)][-100:]
 after=snapshot();(out/"source-after.json").write_bytes(after);r["source_after_sha256"]=sha(after);r["source_before_after_equal"]=after==snap
 (out/"formatter-auxiliary-after.json").write_bytes(auxraw);r["formatter_auxiliary_before_after_equal"]=True
 need(rec["status"]=="RETURNED" and rec["returncode"]==0 and rec["termination_confirmed"],"original stage8 test gate failed; raw records retained")
 need(r["junit"] is not None and r["junit"]["failures"]=="0" and r["junit"]["errors"]=="0","JUnit failed or missing")
 ids=re.findall(r"Nextest run ID ([0-9a-f-]{36}) with nextest profile: local",text);need(len(ids)==1 and r["junit"]["uuid"]==ids[0],"JUnit run identity differs")
 cases=r["junit"]["cases"];need(len(cases)>0 and str(len(cases))==r["junit"]["tests"] and len({(c["classname"],c["name"]) for c in cases})==len(cases),"JUnit case inventory incomplete or duplicate")
 need(all(not c["failed"] and not c["error"] and not c["skipped"] for c in cases),"JUnit contains failed/error/skipped case")
 required={(c["package"],c["name"]) for c in REQUIRED_CASES}
 observed={(c["classname"],c["name"]) for c in cases}
 need(required<=observed,"actual complete source-defined maintenance scope was not executed")
 if phase=="scope":need(observed==required and len(cases)==45,"exact source-defined scope selected different cases")
 if phase!="scope":need("0 skipped" in text and len(cases)>=402,"complete project invocation skipped original tests")
 need(sha(config)=="e9aa471a55fea0dc59df110a7bba7d20560097b8d22c5d48f54f9fc2b9e03614" and nc["profile"]["default"]["slow-timeout"]=={"period":"30s","terminate-after":2} and nc["profile"]["default"]["retries"]==1 and nc["profile"]["local"]["inherits"]=="default","original nextest defaults or original overrides changed")
 r["status"]="PASS_TWO_COMPLETE_ORIGINAL_FIXTURE_FAMILIES_NEW_SOURCE_FULL_PROJECT_PENDING";save()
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
print(json.dumps({"status":r["status"],"report":str(out/"REPORT.json"),"bytes":len(raw),"sha256":sha(raw),"error":r.get("error"),"postcheck_error":r.get("postcheck_error"),"test_receipt_summary":({k:r["test_receipt"].get(k) for k in ("status","returncode","wall_ns","cleanup_wall_ns","termination_confirmed","resource_before","resource_after","actual_child_resource_binding","owned_descendants")} if r.get("test_receipt") else None),"summary_lines":r.get("summary_lines"),"stderr_tail":r.get("stderr_tail")},sort_keys=True),flush=True)
sys.exit(0 if r["status"].startswith("PASS_") else 1)
