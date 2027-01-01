import hashlib,json,os,pathlib,re,signal,stat,subprocess,sys,time,traceback
BASE=pathlib.Path("/home/qian-qi/hia-audit-38b4-20261211/runtime-composition-source-controls-8b6b-38b4-v1")
SOURCE=BASE/"source"
EVIDENCE=BASE/"evidence"
TMP=BASE/"tmp"
EXPECTED_HEAD="8b6b970a2d380c839933a4be2265baa4d6c6b6e8"
EXPECTED_TREE="92c33efa6379489b38922bd602522f70bfa83893"
PARENT="92241bbc2b2f18a6c246d4c80fc85857d7fa16cc"
MAIN="8da8ca25a59c186c155d9456ae17bd3836e53dd5"
OLD=pathlib.Path("/home/qian-qi/hia-audit-38b4-20261211/runtime-preflight-fixture-compiled-9224-38b4-v1")
RUST=pathlib.Path("/home/qian-qi/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin")
CHANGED={"tests/hia_native_helper_mcp_integration.py","tests/test_hia_native_helper_mcp_integration.py",".github/workflows/hia-audited-candidate-integration.yml",".github/workflows/hia-common-native-integration.yml","docs/HIA_TYPED_WORKSPACE_PROVIDER_V1.md"}
PINS={"tests/hia_native_helper_mcp_integration.py":"632501211a673c3cfbce0f4adc5d4257438f3e81307d6cad6ecaccc88c9c83e7","tests/test_hia_native_helper_mcp_integration.py":"946af3d47a901030e7afcba456e716312281fb53207f132f1b6ce03eca565ef5",".github/workflows/hia-audited-candidate-integration.yml":"2e0d1db37e7cb7259d16660339ee7b76bd1d7d9f08b435fb78ee1cd57532a04d",".github/workflows/hia-common-native-integration.yml":"2d8471a4968422894e3527dc71249181ab0eb4f6176e1b978a02281536b2b824"}
def sha(raw):return hashlib.sha256(raw).hexdigest()
def wire(value):return (json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False)+"\n").encode()
def put(path,raw):
 with path.open("xb") as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
def save(name,value):put(EVIDENCE/name,wire(value))
def notice(value):print(json.dumps(value,sort_keys=True),flush=True)
env=dict(os.environ)
env.update(PYTHONDONTWRITEBYTECODE="1",TMPDIR=str(TMP),GIT_TERMINAL_PROMPT="0",CARGO_NET_OFFLINE="true",RUSTUP_TOOLCHAIN="1.95.0",RUSTFMT=str(RUST/"rustfmt"))
env["PATH"]=str(RUST)+":/usr/bin:/bin"
# Git fixtures must not load an operator's global hooks, filters or signing rules.
env.update(GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL="/dev/null")
report={"schema":"hepta.audit.runtime-source-controls.v1","status":"HOLD","source_head":EXPECTED_HEAD,"source_tree":EXPECTED_TREE,"commands":[],"source_before":None,"source_after":None,"source_unchanged":False,"scope":{"unit_and_source_controls_only":True,"actual_worker_execution":False,"actual_ssh_campaign":False,"permission_or_cgroup_experiments":False,"rust_compiled":False,"historical_rust_results_relabelled":False,"unit_declared_methods":101,"unit_effective_cases_expected":104,"unit_inherited_cases":3,"rea_cases_expected":29},"limits":{"ordinary_command_wall_seconds":120,"git_fetch_wall_seconds":180,"child_cleanup_seconds":3,"durable_outer_wall_seconds":900,"inner_supervisor_wall_seconds":840,"budget_provenance":"independent source-only supervisor; original workflows have job limits but no per-command timeout","business_budgets_modified":False,"retries":0}}
started=time.monotonic()
GLOBAL_DEADLINE=started+840
def command(label,argv,*,cwd=BASE,limit=120,required=True):
 limit=min(limit,int(GLOBAL_DEADLINE-time.monotonic()))
 if limit<=0:raise RuntimeError("source supervisor deadline reached before command")
 out=EVIDENCE/(label+".stdout");err=EVIDENCE/(label+".stderr");begin=time.monotonic_ns()
 row={"label":label,"argv":[str(x) for x in argv],"cwd":str(cwd),"wall_limit_seconds":limit,"cleanup_seconds":3,"timeout":False}
 report["commands"].append(row)
 notice({"event":"COMMAND_STARTED","label":label})
 with out.open("xb") as stdout,err.open("xb") as stderr:
  proc=subprocess.Popen(row["argv"],cwd=cwd,env=env,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,start_new_session=True)
  row["pid"]=proc.pid
  try:proc.wait(timeout=limit)
  except subprocess.TimeoutExpired:
   row["timeout"]=True
   try:os.killpg(proc.pid,signal.SIGTERM)
   except ProcessLookupError:pass
   try:proc.wait(timeout=3)
   except subprocess.TimeoutExpired:
    try:os.killpg(proc.pid,signal.SIGKILL)
    except ProcessLookupError:pass
    proc.wait(timeout=3)
  row["returncode"]=proc.returncode
  stdout.flush();stderr.flush();os.fsync(stdout.fileno());os.fsync(stderr.fileno())
 row["wall_ns"]=str(time.monotonic_ns()-begin)
 for key,path in (("stdout",out),("stderr",err)):
  raw=path.read_bytes();row[key]={"path":str(path),"bytes":len(raw),"sha256":sha(raw)}
 notice({"event":"COMMAND_COMPLETED","label":label,"returncode":row["returncode"],"timeout":row["timeout"],"wall_ns":row["wall_ns"]})
 if required and (row["returncode"]!=0 or row["timeout"]):raise RuntimeError(label+" failed")
 return out.read_bytes(),err.read_bytes(),row
def git(label,args,*,root=SOURCE,limit=60,required=True):
 return command(label,["git","--no-replace-objects","-C",root,*args],cwd=BASE,limit=limit,required=required)
def snapshot(label):
 raw,_,_=git(label+"-tree",["ls-tree","-r","-z","--full-tree","HEAD"])
 rows=[]
 for entry in raw.split(b"\0"):
  if not entry:continue
  metadata,name=entry.split(b"\t",1);mode,kind,blob=metadata.decode("ascii").split()
  if kind!="blob" or mode not in ("100644","100755"):raise RuntimeError("unsupported source entry")
  rel=name.decode("utf-8");p=pathlib.PurePosixPath(rel)
  if p.is_absolute() or ".." in p.parts:raise RuntimeError("noncanonical source path")
  path=SOURCE/rel;info=path.lstat()
  if not stat.S_ISREG(info.st_mode):raise RuntimeError("nonregular source entry: "+rel)
  raw=path.read_bytes()
  if hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()!=blob:raise RuntimeError("source differs from Git: "+rel)
  if bool(info.st_mode&0o111)!=(mode=="100755"):raise RuntimeError("source executable mode differs: "+rel)
  rows.append({"path":rel,"git_mode":mode,"mode":format(stat.S_IMODE(info.st_mode),"04o"),"git_blob":blob,"bytes":len(raw),"sha256":sha(raw)})
 rows.sort(key=lambda r:r["path"]);full=wire(rows);path=EVIDENCE/(label+".json");put(path,full)
 status,_,_=git(label+"-status",["status","--porcelain","--untracked-files=all"])
 if status:raise RuntimeError("source is dirty")
 return rows,{"path":str(path),"files":len(rows),"bytes":len(full),"sha256":sha(full),"clean":True}
before_rows=None
try:
 if not BASE.is_dir() or any((BASE/name).exists() for name in ("source","evidence","tmp")):raise RuntimeError("fresh owned base required")
 EVIDENCE.mkdir();TMP.mkdir(mode=0o700)
 selected=None
 for index,path in enumerate((OLD,OLD/"source")):
  if not path.is_dir():continue
  raw,_,row=git("old-source-"+str(index),["rev-parse","--show-toplevel"],root=path,required=False)
  if row["returncode"]==0 and pathlib.Path(raw.decode().strip()).resolve()==path.resolve():
   head,_,_=git("old-head-"+str(index),["rev-parse","HEAD"],root=path)
   if head.decode().strip()!=PARENT:raise RuntimeError("old object-source HEAD is not9224")
   if selected is not None:raise RuntimeError("ambiguous supplied object source")
   selected=path
 if selected is None:raise RuntimeError("supplied old9224 checkout absent")
 report["object_source"]={"path":str(selected),"head":PARENT,"read_only":True}
 command("clone",["git","clone","--no-checkout","--shared","--template=",str(selected),str(SOURCE)],limit=180)
 git("fetch-exact",["fetch","--no-tags","--no-recurse-submodules","--depth=1","https://github.com/TrillionniumFoundation/hepta-runtime.git",EXPECTED_HEAD],limit=180)
 git("checkout",["-c","core.autocrlf=false","checkout","--detach",EXPECTED_HEAD],limit=120)
 head,_,_=git("source-head",["rev-parse","HEAD"])
 tree,_,_=git("source-tree",["rev-parse","HEAD^{tree}"])
 if head.decode().strip()!=EXPECTED_HEAD or tree.decode().strip()!=EXPECTED_TREE:raise RuntimeError("source identity mismatch")
 commit,_,_=git("source-commit",["cat-file","-p","HEAD"])
 parents=[x.split(" ",1)[1] for x in commit.decode().splitlines() if x.startswith("parent ")]
 if parents!=[PARENT,MAIN]:raise RuntimeError("source parents mismatch")
 changed,_,_=git("exact-five-paths",["diff","--name-only",PARENT,EXPECTED_HEAD])
 changed=set(changed.decode().splitlines())
 if changed!=CHANGED:raise RuntimeError("source delta is not the reviewed five paths")
 report["changed_paths"]=sorted(changed)
 inputs={}
 for name in ("Cargo.toml","Cargo.lock","build.rs","src","vendor"):
  left,_,_=git("old-domain-"+name.replace(".","_"),["rev-parse",PARENT+":"+name])
  right,_,_=git("new-domain-"+name.replace(".","_"),["rev-parse",EXPECTED_HEAD+":"+name])
  if left!=right:raise RuntimeError("Rust input domain changed: "+name)
  inputs[name]=left.decode().strip()
 report["unchanged_rust_input_objects"]=inputs
 for path,pin in PINS.items():
  if sha((SOURCE/path).read_bytes())!=pin:raise RuntimeError("reviewed path pin mismatch: "+path)
 before_rows,report["source_before"]=snapshot("SOURCE-BEFORE")
 save("SOURCE-READY.json",{"head":EXPECTED_HEAD,"tree":EXPECTED_TREE,"parents":parents,"source":report["source_before"],"changed_paths":sorted(changed),"unchanged_rust_input_objects":inputs,"reviewed_path_pins":PINS,"qualification":False})
 toolpaths={"python":pathlib.Path(sys.executable).resolve(),"cargo":RUST/"cargo","rustfmt":RUST/"rustfmt","rustc":RUST/"rustc"}
 report["tools"]={}
 for name,path in toolpaths.items():
  raw=path.read_bytes();report["tools"][name]={"path":str(path),"bytes":len(raw),"sha256":sha(raw)}
 command("python-version",[sys.executable,"--version"])
 cargo_version,_,_=command("cargo-version",[RUST/"cargo","--version"])
 rustc_version,_,_=command("rustc-version",[RUST/"rustc","--version"])
 command("rustfmt-version",[RUST/"rustfmt","--version"])
 if not cargo_version.startswith(b"cargo 1.95.0 ") or not rustc_version.startswith(b"rustc 1.95.0 "):raise RuntimeError("toolchain not exact1.95")
 def unittest_result(label,stderr,expected):
  matches=re.findall(rb"Ran ([0-9]+) tests? in ([0-9.]+)s",stderr)
  if len(matches)!=1 or int(matches[0][0])!=expected:raise RuntimeError(label+" test count differs")
  if not re.search(rb"(?:^|\n)OK\s*$",stderr) or re.search(rb"\bskipped\b|\bexpected failure\b|\bunexpected success\b",stderr,re.I):raise RuntimeError(label+" not complete strict OK")
  return {"tests_run":expected,"failures":0,"errors":0,"skips":0,"runner_seconds":matches[0][1].decode(),"raw_log_sha256":sha(stderr)}
 command("cargo-fmt",[RUST/"cargo","fmt","--all","--","--check"],cwd=SOURCE)
 _,rea_stderr,_=command("rea-source-tests",[sys.executable,"-B","tests/rea_compatibility_ledger_tests.py","-v"],cwd=SOURCE)
 report["rea_tests"]=unittest_result("rea-source-tests",rea_stderr,29)
 mapping_stdout,_,_=command("rea-check-mapping",[sys.executable,"-B","scripts/rea_compatibility_ledger.py","check-mapping"],cwd=SOURCE)
 report["mapping_stdout_sha256"]=sha(mapping_stdout)
 report["mapping_report"]=json.loads(mapping_stdout)
 mapping=report["mapping_report"]
 if mapping.get("mapping_check")!="PASS" or mapping.get("raw_reference_authenticity")!="NOT_REVERIFIED" or mapping.get("parity_gate")!="OPEN" or mapping.get("open_tools")!=229 or mapping.get("qualified_tools")!=0:raise RuntimeError("mapping scope or open qualification changed")
 _,integration_stderr,_=command("integration-source-tests",[sys.executable,"-I","-B","tests/test_hia_native_helper_mcp_integration.py","-v"],cwd=SOURCE)
 report["integration_tests"]=unittest_result("integration-source-tests",integration_stderr,104)
 report["status"]="PASS"
except BaseException as error:
 report["status"]="HOLD";report["error"]={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()}
finally:
 if before_rows is not None:
  try:
   after_rows,report["source_after"]=snapshot("SOURCE-AFTER")
   report["source_unchanged"]=(after_rows==before_rows)
   if not report["source_unchanged"]:report["status"]="HOLD";report["source_error"]="full tracked bytes/modes changed"
  except BaseException as error:
   report["status"]="HOLD";report["source_error"]=str(error)
 report["wall_seconds"]=time.monotonic()-started
 if EVIDENCE.is_dir():
  save("RESULT.json",report);raw=(EVIDENCE/"RESULT.json").read_bytes()
  notice({"status":report["status"],"result":str(EVIDENCE/"RESULT.json"),"bytes":len(raw),"sha256":sha(raw),"source_unchanged":report["source_unchanged"]})
 else:notice({"status":"HOLD","error":report.get("error")})
raise SystemExit(0 if report["status"]=="PASS" and report["source_unchanged"] else 1)
