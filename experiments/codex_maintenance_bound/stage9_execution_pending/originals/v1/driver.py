import contextlib,hashlib,importlib.util,io,json,os,resource,signal,sys,time,traceback,unittest
from pathlib import Path
payload=json.loads(sys.stdin.read())
root=Path("/Users/qianqi/HeptaRuntimeTasks/hia-maintenance-execution-readback-20261203-2c4ada-v1")
root.mkdir(mode=0o700,exist_ok=False)
started=time.monotonic_ns()
report={"schema":"hepta.runtime.maintenance-execution-reader-offline-controls.v1","status":"HOLD",
"source_commit":"4f7f19893203b8768afbb3388bb82150d876053e","synthetic_provider_evidence":True,
"production_execution_connected":False,"provider_qualification":False,"model_requests":0,"input_count_requests":0,
"account_or_authentication_accessed":False,"work_seconds":60,"cleanup_seconds":3,"children_created":0,
"source_before":[],"source_after":[],"money":None}
def sha(b):return hashlib.sha256(b).hexdigest()
def save():
 raw=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode()
 p=root/"REPORT.json";p.write_bytes(raw)
 with p.open("rb") as f:os.fsync(f.fileno())
 return raw
stdout,stderr=io.StringIO(),io.StringIO()
def expired(signum,frame):raise TimeoutError("original 60-second offline control bound")
try:
 for row in payload["files"]:
  raw=row["content"].encode()
  if len(raw)!=row["bytes"] or sha(raw)!=row["sha256"]:raise ValueError("published source payload changed")
  p=root/row["name"];p.write_bytes(raw);p.chmod(0o400)
  report["source_before"].append({"path":str(p),"bytes":len(raw),"sha256":sha(raw),"git_blob":row["git_blob"]})
 sys.path.insert(0,str(root));sys.dont_write_bytecode=True
 spec=importlib.util.spec_from_file_location("test_execution_readback",root/"test_execution_readback.py")
 module=importlib.util.module_from_spec(spec)
 signal.signal(signal.SIGALRM,expired);signal.alarm(60)
 with contextlib.redirect_stdout(stdout),contextlib.redirect_stderr(stderr):
  spec.loader.exec_module(module)
  result=unittest.TextTestRunner(stream=stderr,verbosity=2).run(unittest.defaultTestLoader.loadTestsFromModule(module))
 signal.alarm(0)
 report["tests_run"]=result.testsRun
 report["failures"]=[{"test":str(test),"traceback":error} for test,error in result.failures]
 report["errors"]=[{"test":str(test),"traceback":error} for test,error in result.errors]
 report["skipped"]=[{"test":str(test),"reason":reason} for test,reason in result.skipped]
 if not result.wasSuccessful() or result.testsRun!=35 or result.skipped:raise ValueError("complete offline controls did not pass exactly 35 groups")
 report["status"]="PASS_OFFLINE_ORIGINAL_BYTE_CONTROLS_PENDING_EXECUTION_INTEGRATION"
except BaseException as error:
 signal.alarm(0)
 report["error"]={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()}
finally:
 for row in payload["files"]:
  p=root/row["name"]
  if p.exists():
   raw=p.read_bytes();report["source_after"].append({"path":str(p),"bytes":len(raw),"sha256":sha(raw),"git_blob":row["git_blob"]})
 for name,value in (("stdout",stdout.getvalue()),("stderr",stderr.getvalue())):
  raw=value.encode();(root/name).write_bytes(raw);report[name]={"bytes":len(raw),"sha256":sha(raw),"path":str(root/name)}
 report["source_before_after_equal"]=report["source_before"]==report["source_after"]
 if not report["source_before_after_equal"]:report["status"]="HOLD"
 report["elapsed_ns"]=time.monotonic_ns()-started
 report["rusage"]=dict(zip(("user_s","system_s","max_rss"),resource.getrusage(resource.RUSAGE_SELF)[:3]))
 raw=save()
 print(json.dumps({"status":report["status"],"tests":report.get("tests_run"),"failures":len(report.get("failures",[])),
 "errors":len(report.get("errors",[])),"report":str(root/"REPORT.json"),"bytes":len(raw),"sha256":sha(raw),
 "elapsed_ns":report["elapsed_ns"],"error":report.get("error")},sort_keys=True),flush=True)
raise SystemExit(0 if report["status"].startswith("PASS_") else 1)
