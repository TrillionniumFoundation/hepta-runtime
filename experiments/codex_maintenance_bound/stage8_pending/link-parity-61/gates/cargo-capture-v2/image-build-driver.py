import concurrent.futures,fcntl,hashlib,importlib.util,json,os,pathlib,re,stat,sys,time,tomllib,traceback,xml.etree.ElementTree as ET
os.umask(0o077)
base=pathlib.Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1")
root=base/"stage8-frozen-maintenance-tools-v1";source=root/"source"
payload=json.loads(sys.stdin.read());phase=payload["phase"]
if phase!="image":raise ValueError("original derived CLI image build only")
out=root/"original-cli-image-source61-build-v2";out.mkdir(mode=0o700,exist_ok=False)
r={"schema":"hepta.runtime.codex-development-original-cli-image-source61.v1","full_project_qualification":False,"frozen_maintenance_experiment_changed":False,"status":"HOLD","phase":phase,"model_requests":0,"input_count_requests":0,"work_seconds":1800,"cleanup_seconds":3,"test_threads":8,"original_prior_failed_runs_retained":True,"source_parent_changed":True,"calls":[]}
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
 lp=root/"original-linux-sandbox-full-project-gate-v1/REPORT.json";lb=lp.read_bytes();lv=json.loads(lb)
 need(sha(lb)=="a03b63d79f12c6756365a9b4823bb361021fe4f3eefddb837691ee05f8a65a26" and lv["status"]=="PASS_COMPLETE_LINUX_SANDBOX_PROJECT_FIVE_ORIGINAL_PROJECTS_PENDING" and lv["source_before_after_equal"],"Linux project predecessor differs")
 r["same_source_linux_predecessor"]={"path":str(lp),"bytes":len(lb),"sha256":sha(lb)}

 snap=(root/"original-link-parity-fixtures-apply-v1/source-after.json").read_bytes()
 need(sha(snap)=="ad45591b8ec7b7171bb24b71c5e9e7ad11b0cd8ded113fa6b0c195d29ca2dd70"==binding["source_manifest_sha256"],"reviewed complete source differs")
 rows=json.loads(snap);need(len(rows)==5412,"registered source set incomplete")
 fmtraw=(root/"format-v1/REPORT.json").read_bytes();fmt=json.loads(fmtraw)
 need(sha(fmtraw)=="55bb4e355dfc1416693d8fc275fa31b0f94f3fde0a10933cff0110aa7f95c8e9" and fmt["status"]=="PASS_ORIGINAL_COMPLETE_FORMATTER_SOURCE_CLOSED_NATIVE_TESTS_PENDING","formatter dependency incomplete")
 auxraw=(root/"format-v1/formatter-auxiliary.json").read_bytes();need(sha(auxraw)==fmt["formatter_auxiliary_sha256"],"formatter auxiliary manifest differs")
 auxrows=json.loads(auxraw);need(len(auxrows)==86,"formatter auxiliary inventory differs")
 prior=root/"original-five-projects-source61-gate-v1/REPORT.json";pr=prior.read_bytes();pv=json.loads(pr)
 need(sha(pr)=="2723d3fef503260b0c30dabc3970dd4c1579818b742f992cf12a036ac735980c" and pv["status"]=="PASS_COMPLETE_ORIGINAL_FIVE_PROJECTS_SOURCE61_CLI_AND_WORKSPACE_PENDING" and pv["full_project_qualification"] and pv["actual_full_inventory_matches"] and pv["source_before_after_equal"] and pv["source_after_sha256"]==sha(snap),"complete same-source original five-project gate differs")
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
 private_tmp=pathlib.Path("/var/tmp/hia-p1-image-61-2c4ada-v2")
 for ancestor in (private_tmp.parent,*private_tmp.parent.parents):
  need(not (ancestor/".git").exists() and not (ancestor/".codex").exists(),"temporary fixture has a Git/config ancestor")
 private_tmp.mkdir(mode=0o700,exist_ok=False)
 ts=private_tmp.lstat();need(ts.st_uid==os.getuid() and stat.S_IMODE(ts.st_mode)==0o700 and private_tmp.resolve()==private_tmp,"private temporary root custody differs")
 r["environment_changes"]={"before":{k:env.get(k) for k in ("TMPDIR","LANG","LC_ALL","LC_CTYPE")},"after":{"TMPDIR":str(private_tmp),"LANG":"C","LC_ALL":"C","LC_CTYPE":"C"},"scope":"previous independently proven test fixture corrections; production user configuration untouched"}
 env.update(r["environment_changes"]["after"])
 owned=development


 capture_root=root/"original-cargo-output-custody-controls-v1"
 capture_report=(capture_root/"REPORT.json").read_bytes();capture_control=json.loads(capture_report)
 need(sha(capture_report)=="8fab262c8cb2d2dd087258cd10a6f2b948f9cb27193b7032a7aac16187dc7a49" and capture_control["status"]=="PASS_NORMAL_CARGO_LINK_CAPTURE_NINE_CONTROLS" and capture_control["tests_run"]==9,"normal Cargo cache capture controls incomplete")
 capture_source=capture_root/"cargo_image_capture.py"
 need(sha(capture_source.read_bytes())=="1a889c5644aa9debbc722f623e6609c95e9f711a85736e8c818bb2b328166804","Cargo capture observer source changed")
 capture_spec=importlib.util.spec_from_file_location("source61_cargo_capture",capture_source)
 capture_module=importlib.util.module_from_spec(capture_spec);capture_spec.loader.exec_module(capture_module)
 r["cargo_capture_observer"]={"source":str(capture_source),"sha256":"1a889c5644aa9debbc722f623e6609c95e9f711a85736e8c818bb2b328166804","controls_report_sha256":sha(capture_report),"original_single_link_assumption_failure_sha256":"eaea08b3ceaaef07aa1fdc758798265a44a459b44305645a14eb1bc73d101416","old_failure_retained":True}
 image=base/"cargo-target/debug/codex-maintenance-inspect"
 if image.exists():
  oldraw,oldbinding=capture_module.capture(image,image.parent)
  r["previous_mutable_cargo_image"]={"path":str(image),"bytes":len(oldraw),"sha256":sha(oldraw),"cache_binding":oldbinding,"qualification_inherited":False};del oldraw
 argv=["/home/qian-qi/.cargo/bin/cargo","build","-p","codex-exec","--bin","codex-maintenance-inspect","--features","maintenance-inspection","--locked"]
 r["argv"]=argv;r["test_execution"]=False;r["inspection_execution"]=False;r["model_requests"]=0;r["input_count_requests"]=0;save()
 rec,o,e=owned.run_owned(argv,cwd=source/"codex-rs",stdin=b"",output=out/"original-image-build",timeout_s=1800,cleanup_s=3,memory_bytes=16<<30,maximum_output=4<<30,env=env)
 r["calls"].append({"label":"original-image-build","receipt":rec});r["build_receipt"]=rec;r["build_stdout"]={"bytes":len(o),"sha256":sha(o)};r["build_stderr"]={"bytes":len(e),"sha256":sha(e)}
 need(rec["status"]=="RETURNED" and rec["returncode"]==0 and rec["termination_confirmed"],"original same-source inspection image build failed")
 raw,newbinding=capture_module.capture(image,image.parent)
 bs=image.lstat();need(ident(bs)==newbinding["identity"] and len(raw)==bs.st_size,"captured Cargo image changed before immutable copy")
 capacity=os.statvfs(out);need(capacity.f_bavail*capacity.f_frsize>=bs.st_size+(64<<20),"insufficient space for one immutable observer image")
 r["built_cargo_output_complete_alias_binding"]=newbinding
 need(raw[:7]==b"\x7fELF\x02\x01\x01" and int.from_bytes(raw[18:20],"little")==62,"actual image is not Linux x86_64 ELF")
 frozen=out/"codex-maintenance-inspect"
 fd=os.open(frozen,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o500)
 try:
  view=memoryview(raw)
  while view:
   n=os.write(fd,view);need(n>0,"short immutable image write");view=view[n:]
  os.fsync(fd)
 finally:os.close(fd)
 ds=os.open(out,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(ds)
 finally:os.close(ds)
 fixed=frozen.lstat();need(stat.S_ISREG(fixed.st_mode) and fixed.st_nlink==1 and fixed.st_uid==os.getuid() and stat.S_IMODE(fixed.st_mode)==0o500,"frozen image custody differs")
 h=hashlib.sha256();count=0
 with frozen.open("rb") as stream:
  for part in iter(lambda:stream.read(1<<20),b""):count+=len(part);h.update(part)
 need(ident(fixed)==ident(frozen.lstat()) and count==len(raw) and h.hexdigest()==sha(raw) and ident(image.lstat())==ident(bs),"frozen image full-byte readback differs")
 r["image"]={"path":str(frozen),"bytes":count,"sha256":h.hexdigest(),"identity":ident(fixed),"cargo_output_path":str(image),"cargo_output_identity":ident(bs),"source_manifest_sha256":sha(snap),"copied_without_relink_or_edit":True,"actual_request_inspection_qualified":False}
 del raw
 after=snapshot();(out/"source-after.json").write_bytes(after);r["source_after_sha256"]=sha(after);r["source_before_after_equal"]=after==snap
 (out/"formatter-auxiliary-after.json").write_bytes(auxraw);r["formatter_auxiliary_before_after_equal"]=True
 need(sha(config)=="e9aa471a55fea0dc59df110a7bba7d20560097b8d22c5d48f54f9fc2b9e03614","nextest configuration changed")
 r["status"]="PASS_ACTUAL_SOURCE61_CLI_IMAGE_BUILT_REAL_INSPECTION_PENDING";save()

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
print(json.dumps({"status":r["status"],"report":str(out/"REPORT.json"),"bytes":len(raw),"sha256":sha(raw),"error":r.get("error"),"postcheck_error":r.get("postcheck_error"),"image":r.get("image"),"build_receipt_summary":({k:r["build_receipt"].get(k) for k in ("status","returncode","wall_ns","cleanup_wall_ns","termination_confirmed")} if r.get("build_receipt") else None)},sort_keys=True),flush=True)
sys.exit(0 if r["status"].startswith("PASS_") else 1)
