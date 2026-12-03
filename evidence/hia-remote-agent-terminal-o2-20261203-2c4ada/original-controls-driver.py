from pathlib import Path
import os,sys,json,hashlib,subprocess,time,ast,traceback
os.umask(0o077);started=time.monotonic_ns()
root=Path("/home/qian-qi/HeptaRuntimeTasks/hia-remote-agent-terminal-o2-controls-20261203-2c4ada-v1");root.mkdir(mode=0o700)
source=root/"source";source.mkdir(mode=0o700);tmp=root/"tmp";tmp.mkdir(mode=0o700)
hepta=Path("/home/qian-qi/HeptaRuntimeTasks/hia-remote-agent-product-D6-R6-20261203-2c4ada-v1/hepta")
runtime=Path("/home/qian-qi/HeptaRuntimeTasks/hia-remote-agent-product-D6-R6-20261203-2c4ada-v1/runtime")
def pin(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def need(v,m):
 if not v:raise ValueError(m)
packet=json.load(sys.stdin)
report={"schema":"hepta.remote-agent.O2-original-component-controls.v1","status":"HOLD","frozen":packet["frozen"],"model_invoked":False,"business_request_issued":False,"full_repository_materialization":False,"commands":[],"source_files":{},"new_terminal_reader_actual_control_pending":True}
try:
 for name,content in packet["files"].items():
  p=source/name;p.parent.mkdir(mode=0o700,parents=True,exist_ok=True);raw=content.encode("utf-8")
  need(hashlib.sha1(("blob "+str(len(raw))+"\0").encode()+raw).hexdigest()==packet["blobs"][name]["git_blob_sha1"],"exact Git source blob "+name)
  with p.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
  if p.suffix==".py":ast.parse(raw,filename=str(p))
  report["source_files"][name]={**pin(raw),"git_blob_sha1":packet["blobs"][name]["git_blob_sha1"]}
 heads={}
 for label,p,head in (("hepta",hepta,"c981ee2e9a51406803735c230177321c5cdf59b4"),("runtime",runtime,"79cd6acdc6a412152a8fc80cc12097d1122a57f0")):
  actual=subprocess.check_output(["git","--no-replace-objects","-C",str(p),"rev-parse","HEAD"],timeout=30).decode().strip();need(actual==head,"original product source")
  need(subprocess.check_output(["git","--no-replace-objects","-C",str(p),"status","--porcelain=v1","--untracked-files=no"],timeout=30)==b"","original product checkout changed")
  heads[label]={"path":str(p),"commit":head}
 report["unchanged_original_product_sources"]=heads
 env={k:v for k,v in os.environ.items() if not k.startswith(("HEPTA_HIA_","HIA_TRANSPORT_")) and k not in ("LD_PRELOAD","LD_AUDIT","LD_LIBRARY_PATH","PYTHONPATH","PYTHONHOME")}
 env.update(TMPDIR=str(tmp),PYTHONDONTWRITEBYTECODE="1")
 steps=[("remote-controls",[sys.executable,"-I","-B",str(source/"tests/test_hia_current_native_remote_agent.py"),"-v"]),
 ("loaded-controls",[sys.executable,"-I","-B",str(source/"tests/test_hia_current_native_remote_agent_loaded.py"),"--hepta",str(hepta),"--runtime-source",str(runtime),"--output",str(root/"actual-loaded-original-controls"),"-v"])]
 for label,args in steps:
  t=time.monotonic_ns();p=subprocess.run(args,cwd=source,env=env,capture_output=True,timeout=300)
  (root/(label+".stdout")).write_bytes(p.stdout);(root/(label+".stderr")).write_bytes(p.stderr)
  report["commands"].append({"label":label,"argv":args,"returncode":p.returncode,"wall_ns":time.monotonic_ns()-t,"stdout":pin(p.stdout),"stderr":pin(p.stderr),"outer_test_observer_seconds":300})
  (root/"REPORT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
 for label,p in (("hepta",hepta),("runtime",runtime)):
  need(subprocess.check_output(["git","--no-replace-objects","-C",str(p),"rev-parse","HEAD"],timeout=30).decode().strip()==heads[label]["commit"],"original source head changed")
  need(subprocess.check_output(["git","--no-replace-objects","-C",str(p),"status","--porcelain=v1","--untracked-files=no"],timeout=30)==b"","original source changed during controls")
 need(all(row["returncode"]==0 for row in report["commands"]),"original component control failed")
 report.update(status="PASS_ORIGINAL_REMOTE_AND_LOADED_COMPONENT_CONTROLS",original_product_sources_unchanged=True,all_original_inner_budgets_unchanged=True,whole_agent_qualified=False)
except Exception as e:
 report["error"]=type(e).__name__+": "+str(e);report["traceback"]=traceback.format_exc()
report["wall_ns"]=time.monotonic_ns()-started
raw=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode();(root/"REPORT.json").write_bytes(raw)
print(json.dumps({"status":report["status"],"report":str(root/"REPORT.json"),"pin":pin(raw),"commands":[{"label":x["label"],"returncode":x["returncode"],"wall_ns":x["wall_ns"]} for x in report["commands"]],"error":report.get("error"),"wall_ns":report["wall_ns"]},sort_keys=True))
raise SystemExit(0 if report["status"]=="PASS_ORIGINAL_REMOTE_AND_LOADED_COMPONENT_CONTROLS" else 1)
