#!/usr/bin/env python3
"""Local original Rust test commands; not full or prospective GitHub qualification."""
from pathlib import Path
import hashlib,importlib.util,json,os,re,subprocess,sys,time,traceback
TASK=Path("/home/qian-qi/hia-audit-38b4-20261211")
SOURCE=TASK/"runtime-common-arm-leaf-tempfix-38b4"
WORK=SOURCE
OUT=TASK/"evidence/runtime/common-arm-leaf-integration-38b4/full-rust-nextest-119f-v2"
TARGET=TASK/"runtime-common-arm-leaf-full-target-40ae-38b4"
HEAD="119f8f8ee173f1142f689e028a717f79f25ab121"
TREE="38effbc7aad12a68dc3f91df46e3b6e08ff20cab"
NEXTEST=TASK/"audit-rust-tools/bin/cargo-nextest"
assert sys.flags.isolated==1 and sys.dont_write_bytecode
assert not OUT.exists() and WORK.is_dir() and TARGET.is_dir(),"new successor outcome directory with explicitly retained debug cache"
os.umask(0o022);OUT.mkdir(mode=0o700)
report={"schema":"hepta.audit.runtime-original-rust-test-commands.v1","status":"STARTED",
 "scope":{"local_actual_commands":True,"full_CI_qualified":False,"prospective_merge_qualified":False,
 "production_authority":False,"normal_debug_profiles_retained":True,"retry_count":0,"test_threads":1},
 "source_commit":HEAD,"source_tree":TREE,"commands":[],"versions":[],
 "supervisor_budget_seconds":9000,"cleanup_reserve_seconds":10}
start=time.monotonic();deadline=start+8990
def digest(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def require(ok,message):
 if not ok:raise RuntimeError(message)
def save():
 report["elapsed_seconds"]=time.monotonic()-start
 tmp=OUT/"report.json.tmp";tmp.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");tmp.replace(OUT/"report.json")
def actual_map(root):
 rows=subprocess.check_output(["git","--no-replace-objects","ls-tree","-r","--full-tree","-z","HEAD"],cwd=root);values={}
 for row in rows.split(b"\0"):
  if not row:continue
  metadata,name=row.split(b"\t",1);mode,kind,oid=metadata.split()
  require(kind==b"blob" and mode in (b"100644",b"100755"),"nonordinary source tree")
  name=name.decode();path=root/name;require(path.is_file() and not path.is_symlink(),"source type differs")
  raw=path.read_bytes();require(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==oid.decode(),"source bytes differ from exact tree")
  values[name]=hashlib.sha256(raw).hexdigest()
 raw=(json.dumps(values,sort_keys=True,separators=(",",":"))+"\n").encode()
 return values,hashlib.sha256(raw).hexdigest()
try:
 prior=TASK/"evidence/runtime/common-arm-leaf-integration-38b4/full-rust-nextest-40ae-v1/report.json"
 require(digest(prior)=="da9c3f11e6db628b7f9955068a2c32d0bb7d002b204f4b91e2288f1a3b9cb73d","original failed report changed")
 predecessor=json.loads(prior.read_bytes());require(predecessor["status"]=="HOLD" and predecessor["commands"][0]["exit_code"]==100,"original failure identity changed")
 report["predecessor"]={"source":"40ae83582389a2879a5c0d8299819a2046021a4e","job":"1a26f435737-10ced-13669","status":"HOLD","report_sha256":digest(prior),"all_features":{"run":2781,"passed":2767,"failed":14,"skipped":46},"no_default_features":"NOT_RUN"}
 report["build_cache_provenance"]={"target":str(TARGET),"initial_source":"40ae83582389a2879a5c0d8299819a2046021a4e","original_debug_profiles":True,"cache_is_not_qualification":True,"normal_cargo_rebuild_of_changed_inputs_required":True}
 preflight=TASK/"evidence/runtime/common-arm-leaf-integration-38b4/tempfix-v2/preflight.json"
 observed=json.loads(preflight.read_bytes());require(observed["status"]=="PASS" and observed["original_corpus_bytes"]==8392715 and observed["bound_socket_bytes"]==103 and observed["probe_cleanup_confirmed"] is True,"short-directory actual corpus/socket preparation missing")
 report["preparation_fix"]=observed
 mem={line.split(":")[0]:int(line.split()[1])*1024 for line in Path("/proc/meminfo").read_text().splitlines()
      if line.startswith(("MemTotal:","MemAvailable:","SwapTotal:","SwapFree:"))}
 space=os.statvfs(TASK)
 report["resources_before"]={"memory_bytes":mem,"available_disk_bytes":space.f_bavail*space.f_frsize,
  "cargo_jobs":1,"requested_memory_max_bytes":8589934592,"requested_cpu_quota_percent":400}
 require(mem["MemAvailable"]>=8589934592,"insufficient observed memory for original-profile compilation")
 require(space.f_bavail*space.f_frsize>=40*1024**3,"insufficient observed private target space")
 require(digest(NEXTEST)=="e5a7a990c08c34dec5184f30fc3cbc21860f0a0dc89d0aa09efd19b53e910aa8","pinned nextest changed")
 report["runner"]={"path":str(NEXTEST),"sha256":digest(NEXTEST),"version":"0.9.137"}
 sys.path.insert(0,str(SOURCE/"scripts"))
 spec=importlib.util.spec_from_file_location("source_local_qualification",SOURCE/"scripts/local_qualification.py")
 q=importlib.util.module_from_spec(spec);spec.loader.exec_module(q)
 report["source_guard_sha256"]=digest(SOURCE/"scripts/local_qualification.py")
 require(q.RUST_VERSION=="1.95.0" and q.NEXTEST_VERSION=="0.9.137","original version gate changed")
 q.assert_no_executable_checkout_config(SOURCE)
 require(not q.git(SOURCE,"for-each-ref","--format=%(refname)","refs/replace").strip(),"replacement refs")
 require(q.git(SOURCE,"rev-parse","HEAD").decode().strip()==HEAD,"source commit differs")
 require(q.git(SOURCE,"rev-parse","HEAD^{tree}").decode().strip()==TREE,"source tree differs")
 report["worktree"]=str(WORK)
 fmt,count=q.check_source_bytes(WORK);before,before_sha=actual_map(WORK)
 require(count==len(before)==5365,"tracked source count differs")
 require(before_sha=="c65c81cea09c40219892b5cd5f0e92585c1605779aa0360d8d5413d3dfbfbce5","source snapshot differs")
 (OUT/"source-before.json").write_text(json.dumps(before,indent=2)+"\n")
 report["source_before"]={"object_format":fmt,"files":count,"sha256":before_sha}
 tmp=Path("/home/qian-qi/r38b4")
 require(tmp.is_dir() and not tmp.is_symlink() and tmp.stat().st_uid==os.getuid() and tmp.stat().st_mode&0o777==0o700 and not any(tmp.iterdir()),"owned short temporary directory changed or is not empty")
 require(len(os.fsencode(tmp))==19 and tmp.stat().st_dev==TASK.stat().st_dev,"short temporary directory filesystem or byte length changed")
 env=q.safe_env(WORK);env["PATH"]=str(NEXTEST.parent)+os.pathsep+env.get("PATH","")
 env["CARGO_BUILD_JOBS"]="1";env["CARGO_TARGET_DIR"]=str(TARGET);env["TMPDIR"]=str(tmp);env["CARGO_TERM_COLOR"]="never"
 q.check_command_search_path(env["PATH"],WORK)
 require(not any(k.startswith("CARGO_PROFILE_") for k in env),"debug/profile override")
 require(not any(k in env for k in ("RUSTFLAGS","CARGO_ENCODED_RUSTFLAGS","RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER")),"compiler overrides")
 report["environment"]={k:env[k] for k in ("RUSTUP_TOOLCHAIN","CARGO_BUILD_JOBS","CARGO_INCREMENTAL","CARGO_TARGET_DIR",
  "TMPDIR","CARGO_TERM_COLOR","GIT_NO_REPLACE_OBJECTS","GIT_CONFIG_GLOBAL","GIT_CONFIG_NOSYSTEM")}
 report["debug_profile_overrides_present"]=False
 versions=(("rustc",("rustc","--version"),"rustc 1.95.0 "),("cargo",("cargo","--version"),"cargo 1.95.0 "),
  ("nextest",("cargo","nextest","--version"),"cargo-nextest 0.9.137 "),("ripgrep",("rg","--version"),"ripgrep "),
  ("python-jsonschema",("/usr/bin/python3","-B","-c","import jsonschema; print(jsonschema.__version__)"),""))
 for label,argv,prefix in versions:
  entry=q.execute_bounded(argv,WORK,env,OUT/(label+"-version.log"),30,8*1024*1024)
  report["versions"].append({"name":label,**entry});save()
  require(entry["outcome"]=="pass","original prerequisite failed: "+label)
  if prefix:require((OUT/entry["log"]).read_text().startswith(prefix),"version differs: "+label)
 expected=[("test_all_features",("cargo","nextest","run","--locked","--all-targets","--all-features","--test-threads","1","--retries","0","--no-fail-fast")),
  ("test_no_default_features",("cargo","nextest","run","--locked","--all-targets","--no-default-features","--test-threads","1","--retries","0","--no-fail-fast"))]
 selected=[entry for entry in q.CHECKS if entry[0] in {name for name,_ in expected}]
 require(selected==expected,"original full Rust command recipe changed")
 for label,argv in selected:
  remaining=int(deadline-time.monotonic());require(remaining>3,"original total budget exhausted")
  report["current_command"]=label;save()
  print(json.dumps({"event":"COMMAND_STARTED","name":label,"argv":argv,"source":HEAD}),flush=True)
  entry=q.execute_bounded(argv,WORK,env,OUT/(label+".log"),remaining,8*1024*1024)
  raw=(OUT/entry["log"]).read_bytes();plain=re.sub(rb"\x1b\[[0-9;]*[A-Za-z]",b"",raw).decode("utf-8","replace")
  summaries=[line for line in plain.splitlines() if "Summary [" in line or "Starting " in line]
  report["commands"].append({"name":label,**entry,"original_summary_lines":summaries})
  q.check_source_bytes(WORK);current,current_sha=actual_map(WORK)
  require(current==before,"source changed during original Rust commands")
  require(q.git(WORK,"rev-parse","HEAD").decode().strip()==HEAD,"source commit moved")
  report["source_after"]={"files":len(current),"sha256":current_sha,"unchanged":True};save()
  print(json.dumps({"event":"COMMAND_FINISHED","name":label,"outcome":entry["outcome"],"exit_code":entry.get("exit_code"),
   "original_summary_lines":summaries}),flush=True)
  require(entry["outcome"]=="pass","original full Rust command failed: "+label)
 report["status"]="LOCAL_ORIGINAL_RUST_TESTS_PASS_NOT_FULL_CI"
except BaseException as exc:
 report["status"]="HOLD";report["error"]={"type":type(exc).__name__,"message":str(exc),"traceback":traceback.format_exc()}
finally:
 save();print(json.dumps({"status":report["status"],"report":str(OUT/"report.json"),
  "sha256":digest(OUT/"report.json"),"source":HEAD,"error":report.get("error")}),flush=True)
if report["status"]!="LOCAL_ORIGINAL_RUST_TESTS_PASS_NOT_FULL_CI":raise SystemExit(1)
