import concurrent.futures,fcntl,hashlib,importlib.util,json,os,pathlib,re,stat,sys,time,tomllib,traceback,xml.etree.ElementTree as ET
os.umask(0o077)
base=pathlib.Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1")
root=base/"stage8-frozen-maintenance-tools-v1";source=root/"source"
payload=json.loads(sys.stdin.read());phase=payload["phase"]
if phase not in {"scope","projects","workspace"}:raise ValueError("unregistered phase")
out=root/("original-"+phase+"-gate-v2");out.mkdir(mode=0o700,exist_ok=False)
r={"schema":"hepta.runtime.codex-maintenance-stage8-original-gate.v1","status":"HOLD","phase":phase,"model_requests":0,"input_count_requests":0,"work_seconds":1800,"cleanup_seconds":3,"test_threads":8,"original_prior_failed_runs_retained":True,"source_parent_changed":False,"calls":[]}
start=time.monotonic_ns();locks=[];rows=None;snap=None;auxrows=None;auxraw=None;before=False;fixture=None
junit_rel="codex-rs/target/nextest/local/junit.xml"
REQUIRED_CASES=[{"package":"codex-tools","name":"json_schema_exact::tests::nested_bounds_and_unspecified_object_members_round_trip_exactly"},{"package":"codex-tools","name":"json_schema_exact::tests::unrepresentable_or_malformed_bounds_fail_instead_of_being_dropped"},{"package":"codex-tools","name":"json_schema_exact::tests::ordinary_parser_keeps_its_original_compatibility_result"},{"package":"codex-tools","name":"json_schema_exact::tests::ordinary_definition_and_composition_bounds_are_still_ignored"},{"package":"codex-api","name":"maintenance_scope::tests::exact_original_and_wire_catalogs_are_admitted_without_mutation"},{"package":"codex-api","name":"maintenance_scope::tests::missing_duplicate_extra_and_changed_original_contracts_are_refused"},{"package":"codex-api","name":"maintenance_scope::tests::hosted_tools_unbound_metadata_and_schema_coercion_are_refused_on_wire"},{"package":"codex-api","name":"maintenance_cli::tests::original_response_client_captures_once_before_any_auth_or_transport"},{"package":"codex-api","name":"maintenance_cli::tests::forbidden_original_fields_are_retained_without_count_or_generation"},{"package":"codex-api","name":"maintenance_cli::tests::alternate_http_websocket_realtime_and_upload_paths_never_reach_wire"},{"package":"codex-api","name":"maintenance_cli::tests::failed_activation_cannot_fall_back_or_be_reset_in_the_same_process"},{"package":"codex-api","name":"maintenance_cli::tests::custody_refuses_public_linked_and_replaced_inputs_and_never_overwrites"},{"package":"codex-api","name":"maintenance_cli::tests::native_executable_hash_and_monotonic_clock_are_actual_not_metadata_claims"},{"package":"codex-api","name":"maintenance_cli::tests::changed_tool_contract_is_captured_but_cannot_reach_count_auth_or_transport"},{"package":"codex-core","name":"tools::spec_plan::maintenance::tests::actual_registry_and_wire_preserve_exactly_the_frozen_eight_tools"},{"package":"codex-core","name":"tools::spec_plan::maintenance::tests::any_changed_mcp_authority_refuses_the_entire_registry"},{"package":"codex-core","name":"tools::spec_plan::maintenance::tests::fabricated_builtin_hosted_and_unqualified_calls_cannot_dispatch"}]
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
 fixpath=root/"original-project-fix-v1/REPORT.json";fixraw=fixpath.read_bytes();fix=json.loads(fixraw)
 need(sha(fixraw)=="a95d1b392459956e4716e1f703962586eb0479ffd50be3ceb71071824e1c364a" and fix["status"]=="PASS_ORIGINAL_PROJECT_FIX_TESTS_PENDING" and fix["command_receipt"]["returncode"]==0 and fix["command_receipt"]["termination_confirmed"],"original source project fix is not complete")
 r["original_fix_dependency"]={"path":str(fixpath),"bytes":len(fixraw),"sha256":sha(fixraw)}
 snap=(root/"original-project-fix-v1/source-after.json").read_bytes();need(sha(snap)=="52c82de3e2542678ad6ddc9c71345d8b1c86eb514632fbff08d3a3e972296d06"==fix["source_after_sha256"],"post-fix source manifest differs")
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
 argv=["/home/qian-qi/.cargo/bin/just","test"]
 if phase=="workspace":argv+=["--workspace"]
 else:
  for name in ("codex-tools","codex-api","codex-model-provider","codex-core","codex-exec"):argv+=["-p",name]
 argv+=["--features","codex-exec/maintenance-inspection","--locked","--test-threads=8"]
 if phase=="scope":
  expression="test(/^("+("|".join(re.escape(c["name"]) for c in REQUIRED_CASES))+")$/)"
  argv+=["--lib","-E",expression,"--success-output","final"];r["intentional_selection"]=expression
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
 if phase=="scope":need(observed==required and len(cases)==17,"exact source-defined scope selected different cases")
 if phase!="scope":need("0 skipped" in text and len(cases)>=402,"complete project invocation skipped original tests")
 need(sha(config)=="e9aa471a55fea0dc59df110a7bba7d20560097b8d22c5d48f54f9fc2b9e03614" and nc["profile"]["default"]["slow-timeout"]=={"period":"30s","terminate-after":2} and nc["profile"]["default"]["retries"]==1 and nc["profile"]["local"]["inherits"]=="default","original nextest defaults or original overrides changed")
 r["status"]="PASS_ORIGINAL_"+phase.upper()+"_GATE";save()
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
print(json.dumps({"status":r["status"],"report":str(out/"REPORT.json"),"bytes":len(raw),"sha256":sha(raw),"error":r.get("error"),"postcheck_error":r.get("postcheck_error"),"test_receipt":r.get("test_receipt"),"summary_lines":r.get("summary_lines"),"stderr_tail":r.get("stderr_tail")},sort_keys=True),flush=True)
sys.exit(0 if r["status"].startswith("PASS_") else 1)
