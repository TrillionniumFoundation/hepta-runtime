import fcntl,hashlib,importlib.util,json,os,pathlib,shutil,subprocess,sys,time,traceback
os.umask(0o077)
base=pathlib.Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1")
prior=base/"stage7b-namespace-controls-v2";source=prior/"source"
out=base/"stage7b-original-resume-syscall-diagnosis-v1"
out.mkdir(mode=0o700,exist_ok=False)
lock=(base/"resume-diagnostic-v1.lock").open("a+b");fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
payload=json.load(sys.stdin)
report={"schema":"hepta.runtime.original-resume-bounded-diagnosis.v1","status":"HOLD","original_gate_status":"HOLD","whole_gate_repeated":False,"original_test_budget_seconds":60,"cleanup_seconds":3,"product_model_requests":0,"product_input_count_requests":0,"local_mock_test":True,"paid_provider_probe":False,"trace_reads_writes_payload":False,"no_qualification_upgrade":True,"source":str(source),"original_report":{"path":str(prior/"report.json")},"source_inputs":{}}
started=time.monotonic_ns()
def sha(raw):return hashlib.sha256(raw).hexdigest()
def save():
 report["elapsed_ns"]=time.monotonic_ns()-started
 (out/"REPORT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
def filepin(p):
 before=p.stat();h=hashlib.sha256()
 with p.open("rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 after=p.stat()
 assert (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),str(p)
 return {"path":str(p),"bytes":before.st_size,"sha256":h.hexdigest(),"dev":before.st_dev,"inode":before.st_ino,"mode":before.st_mode&0o777,"mtime_ns":before.st_mtime_ns,"ctime_ns":before.st_ctime_ns}
try:
 for path,expected in payload["official_sources"].items():
  p=source/path;raw=p.read_bytes();assert raw.decode()==expected,"original test source differs: "+path
  report["source_inputs"][path]=filepin(p)
 for name,expected in (("report.json","4b961b95b4e5f3bfc6aabdc71e03e2e09eb2a9ec82d24bc1499af3628b5e793a"),("original-project-tests/stderr","233d13fe86e0a2fe712370666f236383c07790848f3ddb518c81e03cd80dd4e2")):
  row=filepin(prior/name);assert row["sha256"]==expected,name;report["source_inputs"][name]=row
 for name in ("original-project-tests/receipt.json","source-before.json","candidate-manifest.json","observer-tools/hia_maintenance_adapter.py","observer-tools/hia_maintenance_isolation.py"):
  report["source_inputs"][name]=filepin(prior/name)
 dep=base/"cargo-target/debug/deps/all-e85a334a32ab75e9.d"
 assert sha(dep.read_bytes())=="6dd802a6388630c590c1bdda0824271d7f38ac0f77751d20eab995cddae4427e"
 binary=dep.with_suffix("");assert binary.stat().st_size==808912584
 exec_binary=base/"cargo-target/debug/codex-exec"
 report["test_binary"]=filepin(binary);report["cli_binary"]=filepin(exec_binary)
 env={k:v for k,v in os.environ.items() if k in {"HOME","USER","LOGNAME","LANG","LC_ALL","LC_CTYPE","TMPDIR","TERM","XDG_CACHE_HOME","RUSTUP_HOME","CARGO_HOME"}}
 env.update(PATH="/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/public-build-tools-v1/uv-prefix/bin:/home/qian-qi/.cargo/bin:/home/qian-qi/.local/bin:/usr/local/bin:/usr/bin:/bin",GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL="/dev/null",GIT_TERMINAL_PROMPT="0",CARGO_TARGET_DIR=str(base/"cargo-target"),CARGO_BUILD_JOBS="8",PYTHONDONTWRITEBYTECODE="1",RUST_BACKTRACE="0",CARGO_INCREMENTAL="0",CARGO_MANIFEST_DIR=str(source/"codex-rs/exec"))
 tracer=shutil.which("strace",path=env["PATH"]);assert tracer,"strace missing"
 report["tracer"]=filepin(pathlib.Path(tracer).resolve())
 spec=importlib.util.spec_from_file_location("resume_original_owned",prior/"observer-tools/hia_maintenance_adapter.py")
 owned=importlib.util.module_from_spec(spec);spec.loader.exec_module(owned)
 trace=out/"trace"
 argv=[tracer,"-f","-ttt","-T","-yy","-s","160","-e","trace=process,open,openat,openat2,close,fsync,fdatasync,futex,clock_nanosleep,connect,poll,ppoll,epoll_wait,epoll_pwait,epoll_ctl","-o",str(trace),str(binary),"suite::resume::exec_resume_last_respects_cwd_filter_and_all_flag","--exact","--nocapture","--test-threads=1"]
 report["argv"]=argv;save()
 receipt,stdout,stderr=owned.run_owned(argv,cwd=source/"codex-rs",stdin=b"",output=out/"original-test",timeout_s=60,cleanup_s=3,memory_bytes=16<<30,maximum_output=4<<30,env=env)
 report["call"]=receipt;report["stdout"]={"bytes":len(stdout),"sha256":sha(stdout)};report["stderr"]={"bytes":len(stderr),"sha256":sha(stderr)}
 report["trace"]=filepin(trace)
 assert report["test_binary"]==filepin(binary) and report["cli_binary"]==filepin(exec_binary),"actual executable changed"
 for row in report["source_inputs"].values():assert row==filepin(pathlib.Path(row["path"])),"original input changed"
 report["original_inputs_unchanged"]=True
 report["status"]="DIAGNOSTIC_COMPLETE_ORIGINAL_GATE_HOLD" if receipt["termination_confirmed"] else "HOLD"
except BaseException as e:
 report["error"]={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
finally:
 save();raw=(out/"REPORT.json").read_bytes()
 print(json.dumps({"status":report["status"],"report":str(out/"REPORT.json"),"bytes":len(raw),"sha256":sha(raw),"error":report.get("error"),"call_status":report.get("call",{}).get("status"),"returncode":report.get("call",{}).get("returncode"),"termination_confirmed":report.get("call",{}).get("termination_confirmed"),"trace":report.get("trace")},sort_keys=True),flush=True)
 fcntl.flock(lock,fcntl.LOCK_UN);lock.close()
sys.exit(0 if report["status"]=="DIAGNOSTIC_COMPLETE_ORIGINAL_GATE_HOLD" else 1)
