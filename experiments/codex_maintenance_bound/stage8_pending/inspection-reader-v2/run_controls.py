import hashlib,importlib.util,json,os,pathlib,sys,time,traceback
os.umask(0o077)
base=pathlib.Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1")
root=base/"stage8-frozen-maintenance-tools-v1"
out=root/"inspection-reader-v2-controls-v1";out.mkdir(mode=0o700,exist_ok=False)
payload=json.loads(sys.stdin.read())
r={"schema":"hepta.runtime.codex-maintenance-stage8-namespace-reader-controls.v1","status":"HOLD","model_requests":0,"input_count_requests":0,"provider_support_claimed":False,"old_reader_modified":False,"sources":[]}
start=time.monotonic_ns()
def sha(b):return hashlib.sha256(b).hexdigest()
def need(ok,msg):
 if not ok:raise ValueError(msg)
try:
 for name,key in [("hia_maintenance_cli_inspect.py","source"),("test_hia_maintenance_cli_inspect.py","tests"),("frozen-catalog.json","catalog")]:
  raw=payload[key].encode();(out/name).write_bytes(raw);r["sources"].append({"path":name,"bytes":len(raw),"sha256":sha(raw)})
 helper=base/"stage7b-namespace-controls-v2/observer-tools/hia_maintenance_adapter.py"
 need(sha(helper.read_bytes())=="6ad95dc192748a0fa5909e1e1e004aa0f04bc9647fa9ac422558cc255a9749ad","original owner changed")
 spec=importlib.util.spec_from_file_location("stage8_reader_owned",helper);owned=importlib.util.module_from_spec(spec);spec.loader.exec_module(owned)
 env={k:v for k,v in os.environ.items() if k in {"HOME","USER","LOGNAME","LANG","LC_ALL","LC_CTYPE","TMPDIR","TERM"}}
 env.update(PATH="/usr/local/bin:/usr/bin:/bin",PYTHONDONTWRITEBYTECODE="1")
 rec,o,e=owned.run_owned([sys.executable,"-I","-B",str(out/"test_hia_maintenance_cli_inspect.py")],cwd=out,stdin=b"",output=out/"controls",timeout_s=60,cleanup_s=3,memory_bytes=1<<30,maximum_output=16<<20,env=env)
 r["receipt"]=rec;r["stdout_sha256"]=sha(o);r["stderr_sha256"]=sha(e);r["stderr"]=e.decode()
 r["controls"]=10
 need(rec["status"]=="RETURNED" and rec["returncode"]==0 and rec["termination_confirmed"] and b"Ran 10 tests" in e and e.rstrip().endswith(b"OK"),"new strict reader controls failed")
 need(all(sha((out/x["path"]).read_bytes())==x["sha256"] for x in r["sources"]),"reader source changed")
 r["status"]="PASS_NAMESPACE_READER_CONTROLS_REAL_CLI_INSPECTION_PENDING"
except BaseException as e:r["error"]={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
finally:
 p=root/"original-project-fix-v1/original-fix/stderr"
 if p.exists():
  with p.open("rb") as f:
   f.seek(0,os.SEEK_END);size=f.tell();f.seek(max(0,size-6000));tail=f.read()
  r["concurrent_project_fix_observation"]={"bytes_observed":size,"tail":tail.decode("utf-8",errors="replace"),"not_a_terminal_or_complete_log_claim":True}
 r["elapsed_ns"]=time.monotonic_ns()-start;(out/"REPORT.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
print(json.dumps(r,sort_keys=True),flush=True)
sys.exit(0 if r["status"].startswith("PASS_") else 1)
