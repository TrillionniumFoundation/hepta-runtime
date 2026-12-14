import json
SPEC=json.loads("{\"branch\":\"audit/hia-retained-observation-normalized-20261214-38b4\",\"build_tools\":{\"cargo\":{\"bytes\":42185192,\"path\":\"/home/qian-qi/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/cargo\",\"sha256\":\"841072d1d92f9e841d9ba5b0814182a0adf064acf4527cd120967b7bc49dcb66\",\"version\":\"cargo 1.95.0 (f2d3ce0bd 2026-03-21)\\nrelease: 1.95.0\\ncommit-hash: f2d3ce0bd7f24a49f8f72d9000448f8838c4e850\\ncommit-date: 2026-03-21\\nhost: x86_64-unknown-linux-gnu\\nlibgit2: 1.9.2 (sys:0.20.4 vendored)\\nlibcurl: 8.15.0-DEV (sys:0.4.83+curl-8.15.0 vendored ssl:OpenSSL/3.5.4)\\nssl: OpenSSL 3.5.4 30 Sep 2025\\nos: Ubuntu 26.4.0 (resolute) [64-bit]\\n\"},\"cargo-nextest\":{\"bytes\":27850008,\"path\":\"/home/qian-qi/hia-audit-38b4-20261211/audit-rust-tools/bin/cargo-nextest\",\"sha256\":\"e5a7a990c08c34dec5184f30fc3cbc21860f0a0dc89d0aa09efd19b53e910aa8\",\"version\":\"cargo-nextest 0.9.137 (75ddba7e9 2026-05-26)\\nrelease: 0.9.137\\ncommit-hash: 75ddba7e911b44c5c0700dac0415d824403de9bd\\ncommit-date: 2026-05-26\\nhost: x86_64-unknown-linux-gnu\\n\"},\"rustc\":{\"bytes\":644784,\"path\":\"/home/qian-qi/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustc\",\"sha256\":\"bff349e72704ff70bc08a234a3847338e797065bbedde5e556808bc87b7bf7c6\",\"version\":\"rustc 1.95.0 (59807616e 2026-04-14)\\nbinary: rustc\\ncommit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860\\ncommit-date: 2026-04-14\\nhost: x86_64-unknown-linux-gnu\\nrelease: 1.95.0\\nLLVM version: 22.1.2\\n\"}},\"cache\":\"/home/qian-qi/hia-audit-38b4-20261211/runtime-typed-terminal-6446-target-38b4-v1\",\"commit\":\"0a18ffd0b057c145601a8f5b039cf58c6c723a5d\",\"cpu_quota_percent\":400,\"evidence\":\"/home/qian-qi/hia-audit-38b4-20261211/evidence/runtime/root-retained-observation-four-modes-0a18-38b4-v1\",\"filter\":\"test(hia_) | test(native_jobs) | test(native_job_)\",\"memory_max_bytes\":8589934592,\"modes\":[{\"feature_flag\":\"--all-features\",\"name\":\"c703-all\",\"profile\":\"c703-native-v1\"},{\"feature_flag\":\"--all-features\",\"name\":\"default-all\",\"profile\":\"default\"},{\"feature_flag\":\"--no-default-features\",\"name\":\"default-no-default\",\"profile\":\"default\"},{\"feature_flag\":\"--no-default-features\",\"name\":\"c703-no-default\",\"profile\":\"c703-native-v1\"}],\"nice\":19,\"outer_seconds\":8100,\"repo\":\"https://github.com/TrillionniumFoundation/hepta-runtime.git\",\"required_tests\":[\"hia_release_terminal_binds_complete_owner_bytes_under_the_original_lock\",\"hia_release_terminal_python_checks_the_compiled_original_request\",\"hia_release_terminal_recorded_component_bytes_are_canonical\",\"hia_release_terminal_recorded_receipts_keep_strict_typed_shape\",\"hia_release_terminal_recorded_evidence_rejects_changed_identity_or_authority\",\"hia_release_terminal_recorded_evidence_keeps_both_unit_and_cgroup_samples\",\"typed_workspace_preflight_checks_scope_before_constructing_worker_requests\",\"hia_retained_contract_registry_is_closed_and_build_profile_specific\",\"hia_retained_schema_recursion_uses_the_explicit_pattern_table\",\"hia_routes_retain_native_owner_admission_and_never_relaunch_an_existing_binding\"],\"source_map_sha256\":\"11478c492c8697617bb5c4a70b190e2e9935847654b5247c41400488c6f4606a\",\"stage_seconds\":1800,\"target\":\"/home/qian-qi/hia-audit-38b4-20261211/runtime-retained-observation-0a18-target-38b4-v1\",\"tool_path\":\"/home/qian-qi/hia-audit-38b4-20261211/audit-rust-tools/bin:/home/qian-qi/.cargo/bin:/usr/bin:/bin\",\"tree\":\"df4e7525829c288f2c0ec5ea9bbc6ed109790924\",\"work\":\"/home/qian-qi/hia-audit-38b4-20261211/runtime-retained-observation-compiled-0a18-38b4-v1\",\"required_default_tests\":[\"hia_retained_ef881_inputs_refuse_new_typed_scope\",\"hia_retained_ef881_router_compatibility_is_the_exact_reviewed_additive_delta\",\"hia_retained_owner_cannot_admit_a_new_request_or_current_subject\",\"hia_retained_owner_keeps_complete_body_profile_subject_and_namespace\",\"hia_retained_terminal_report_keeps_all_original_identity_checks\",\"hia_retained_unknown_response_keeps_the_original_operation_and_contract\",\"hia_retained_completed_observation_confers_no_lease_authority\",\"hia_retained_owner_reader_preserves_exact_predecessor_bytes_and_original_job\",\"hia_retained_owner_reader_rejects_unknown_catalogue_and_changed_original_body\",\"hia_retained_old_and_current_observers_share_the_original_physical_lock\"]}")

import os,sys,json,hashlib,pathlib,subprocess,time,signal,traceback,base64,importlib.util
from pathlib import Path
S=SPEC; E=Path(S["evidence"]); W=Path(S["work"]); T=Path(S.get("target",S["work"]+"/target"))
E.mkdir(mode=0o700,parents=True,exist_ok=False)
started=time.monotonic(); R={"schema":"hepta.audit.runtime-typed-terminal-four-modes.v1","spec":S,"commands":[],"scope":"ordinary targeted Cargo compilation and tests on the frozen combined source; no production Worker campaign or security-policy change"}
def sha(b): return hashlib.sha256(b).hexdigest()
def write(name,obj):
 b=(json.dumps(obj,sort_keys=True,indent=2)+"\n").encode(); p=E/name
 with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
 return {"path":str(p),"bytes":len(b),"sha256":sha(b)}
def meta(p):
 b=p.read_bytes();return {"path":str(p),"bytes":len(b),"sha256":sha(b)}
def run(name,args,seconds,cwd=None,env=None):
 a=E/(name+".stdout");b=E/(name+".stderr"); before=time.monotonic_ns()
 with a.open("xb") as out,b.open("xb") as err:
  p=subprocess.Popen(args,cwd=cwd,env=env,stdout=out,stderr=err,start_new_session=True)
  timeout=False
  try:rc=p.wait(timeout=seconds)
  except subprocess.TimeoutExpired:
   timeout=True;os.killpg(p.pid,signal.SIGTERM)
   try:p.wait(timeout=3)
   except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);p.wait()
   rc=p.returncode
 row={"name":name,"argv":args,"rc":rc,"timeout":timeout,"budget_seconds":seconds,"elapsed_ns":time.monotonic_ns()-before,"stdout":meta(a),"stderr":meta(b)}
 R["commands"].append(row);write("STEP-"+name+".json",row)
 if rc!=0 or timeout:raise RuntimeError(name+" failed rc="+str(rc)+" timeout="+str(timeout))
 return a.read_bytes()
def inventory(name):
 raw=run(name+"-index",["git","ls-files","-s","-z"],30,str(W)); rows=[]
 for entry in raw.split(b"\0"):
  if not entry:continue
  head,path=entry.split(b"\t",1);mode,expected,stage=head.decode().split()
  if stage!="0":raise RuntimeError("unmerged source")
  relative=os.fsdecode(path); p=W/relative
  data=os.fsencode(os.readlink(p)) if mode=="120000" else p.read_bytes()
  git=hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
  if git!=expected:raise RuntimeError("source bytes differ: "+relative)
  actual="120000" if p.is_symlink() else ("100755" if p.stat().st_mode&0o111 else "100644")
  if actual!=mode:raise RuntimeError("source mode differs: "+relative)
  rows.append({"path":relative,"mode":mode,"git_blob":git,"bytes":len(data),"sha256":sha(data)})
 result=write(name+".json",rows);result["count"]=len(rows);return result
try:
 write("BEGIN.json",R)
 W.mkdir(mode=0o700,parents=True,exist_ok=False);T.mkdir(mode=0o700,parents=True,exist_ok=False)
 tmp=E/"tmp";tmp.mkdir(mode=0o700)
 run("init",["git","init","--quiet",str(W)],30)
 run("fetch",["git","fetch","--no-tags","--depth=1",S["repo"],S["branch"]],120,str(W))
 obj=run("commit-object",["git","cat-file","commit",S["commit"]],30,str(W))
 if hashlib.sha1(b"commit "+str(len(obj)).encode()+b"\0"+obj).hexdigest()!=S["commit"]:raise RuntimeError("commit mismatch")
 if run("tree",["git","rev-parse",S["commit"]+"^{tree}"],30,str(W)).decode().strip()!=S["tree"]:raise RuntimeError("tree mismatch")
 run("checkout",["git","checkout","--detach",S["commit"]],30,str(W))
 if run("clean-before",["git","status","--porcelain"],30,str(W)):raise RuntimeError("dirty initial source")
 R["source_before"]=inventory("source-before")
 if R["source_before"]["sha256"]!=S["source_map_sha256"]:raise RuntimeError("normalized source differs")
 run("copy-inactive-cache",["cp","-a","--reflink=auto",S["cache"]+"/.",str(T)],600)
 env=dict(os.environ);env.update({"PATH":S["tool_path"],"CARGO_TARGET_DIR":str(T),"CARGO_BUILD_JOBS":"1","CARGO_INCREMENTAL":"0","CARGO_NET_OFFLINE":"true","TMPDIR":str(tmp),"PYTHONDONTWRITEBYTECODE":"1"})
 env.pop("RUSTFLAGS",None);env.pop("CARGO_ENCODED_RUSTFLAGS",None);env.pop("HEPTA_HIA_BUILD_CONTRACT_PROFILE",None)
 R["tools"]={}
 for name,expected in S["build_tools"].items():
  info=meta(Path(expected["path"]))
  if info["sha256"]!=expected["sha256"] or info["bytes"]!=expected["bytes"]:raise RuntimeError("tool identity differs: "+name)
  R["tools"][name]=info
 if not run("nextest-version",["/home/qian-qi/.cargo/bin/cargo","+1.95.0","nextest","--version"],15,str(W),env).decode().startswith("cargo-nextest 0.9.137 "):raise RuntimeError("nextest version differs")
 R["build_env"]={k:env[k] for k in ("PATH","CARGO_TARGET_DIR","CARGO_BUILD_JOBS","CARGO_INCREMENTAL","CARGO_NET_OFFLINE","TMPDIR","PYTHONDONTWRITEBYTECODE")}
 R["completed_modes"]=[]

 for mode in S["modes"]:
  current=dict(env)
  if mode["profile"]!="default":current["HEPTA_HIA_BUILD_CONTRACT_PROFILE"]=mode["profile"]
  args=["/home/qian-qi/.cargo/bin/cargo","+1.95.0","nextest","run","--locked","--offline","--all-targets",mode["feature_flag"],"--test-threads","1","--retries","0","--no-fail-fast","-E",S["filter"]]
  run(mode["name"],args,S["stage_seconds"],str(W),current)
  combined=(E/(mode["name"]+".stdout")).read_text()+(E/(mode["name"]+".stderr")).read_text()
  lines=[line for line in combined.splitlines() if "Summary" in line]
  import re
  match=re.search(r"(\d+) tests run: (\d+) passed",combined)
  if not match or int(match.group(1))<119 or match.group(1)!=match.group(2):raise RuntimeError("targeted test summary differs: "+mode["name"])
  for required in S["required_tests"]+(S["required_default_tests"] if mode["profile"]=="default" else []):
   if required not in combined:raise RuntimeError("required test absent: "+required)
  row={**mode,"summary":lines,"passed_tests":int(match.group(2)),"actual_worker_business_qualification":False}
  R["completed_modes"].append(row);write("MODE-"+mode["name"]+".json",row)
 R["status"]="FOUR_MODES_TARGETED_PASS"
except Exception as ex:
 R["status"]="HOLD";R["error"]=str(ex);R["traceback"]=traceback.format_exc()
finally:
 try:
  if "source_before" in R:
   R["source_after"]=inventory("source-after")
   R["source_unchanged"]=R["source_before"]["sha256"]==R["source_after"]["sha256"]
   if not R["source_unchanged"]:R["status"]="HOLD"
   R["clean_after"]=not run("clean-after",["git","status","--porcelain"],30,str(W))
   if not R["clean_after"]:R["status"]="HOLD"
 except Exception as ex:R["final_read_error"]=str(ex);R["status"]="HOLD"
 R["elapsed_seconds"]=time.monotonic()-started
 R["remaining_modes"]=[m["name"] for m in S["modes"] if m["name"] not in {c["name"] for c in R.get("completed_modes",[])}]
 record=write("RESULT.json",R);print(json.dumps({"status":R["status"],"result":record,"error":R.get("error"),"completed_modes":R.get("completed_modes",[])}),flush=True)
sys.exit(0 if R["status"]=="FOUR_MODES_TARGETED_PASS" else 1)
