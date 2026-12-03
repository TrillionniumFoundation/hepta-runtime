import hashlib,importlib.util,json,os,pathlib,subprocess,sys,time,traceback
os.umask(0o077)
root=pathlib.Path("/home/qian-qi/HeptaRuntimeTasks/hia-E-service-startup-diagnosis-20261203-2c4ada-v1");root.mkdir(mode=0o700)
p=pathlib.Path("/home/qian-qi/HeptaRuntimeTasks/hia-E-component-execution-20261203-2c4ada-v1/report.json");raw=p.read_bytes();assert hashlib.sha256(raw).hexdigest()=="a98355338a8b5f3248e0620cc4d5456c7323c5d90aad12da65637358dbf7f5be";r=json.loads(raw)
s=pathlib.Path("/home/qian-qi/HeptaRuntimeTasks/hia-E-component-observer-20261203-2c4ada-v1/tests/hia_current_native_component_diagnosis.py");assert hashlib.sha256(s.read_bytes()).hexdigest()=="1c586bbebed0d796a19f3e35258b925848b1a8c2e6917e1da97d3f28fe87a735"
sp=importlib.util.spec_from_file_location("observer",s);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m)
runtime=pathlib.Path("/home/qian-qi/HeptaRuntimeTasks/hia-common-D6-R6-installed-20261203-2c4ada/runtime")
hepta=runtime.with_name("hepta")
a=m.load_runtime(runtime,"hia_current_native_acceptance.py","79cd6acdc6a412152a8fc80cc12097d1122a57f0")
c=m.load_runtime(runtime,"hia_native_helper_mcp_integration.py","79cd6acdc6a412152a8fc80cc12097d1122a57f0")
pub=m.load_runtime(runtime,"hia_installed_public_jobs_integration.py","79cd6acdc6a412152a8fc80cc12097d1122a57f0")
environment={k:v for k,v in c.clean_environment().items() if not k.startswith(("HIA_LOCAL_MCP_","HEPTA_RUNTIME_WORKER_","HEPTA_EFFECT_OWNER_"))};environment["PYTHONDONTWRITEBYTECODE"]="1"
files=[pathlib.Path(x) for x in (r["parent_report"]["path"],r["parent_seal"]["path"],r["service_argv"][0],r["service_argv"][1],r["service_argv"][3])]
before={str(p):m.pin(m.ordinary(p)) for p in files}
assert before[r["service_argv"][0]]["sha256"]==r["service"]["sha256"]
packet=b"".join(json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()+b"\n" for x in [
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"hia-agent-native-qualification","version":"1"}}},
{"jsonrpc":"2.0","method":"notifications/initialized","params":{}},
{"jsonrpc":"2.0","id":2,"method":"ping","params":{}}])
report={"schema":"hia-E-original-native-service-startup-diagnosis.v1","status":"HOLD","parent_status":"HOLD","original_component_report":m.pin(raw),"frozen_product_sources":r["product_sources"],"model_requests":0,"business_mcp_calls":0,"service_argv":r["service_argv"],"inputs_before":before}
try:
 report["command"]=a.capture_owned(["/usr/bin/strace","-f","-qq","-s","256","-e","trace=execve,execveat,open,openat,newfstatat,statx,fcntl,mmap,mprotect,close,exit,exit_group","-o",str(root/"startup.trace"),*r["service_argv"]],root,"startup",cwd=hepta,env=environment,timeout=180,packet=packet)
except BaseException as ex:
 report["error"]={"type":type(ex).__name__,"message":str(ex),"traceback":traceback.format_exc()}
 report["command"]=json.loads((root/"startup.command.json").read_bytes())
report["inputs_after"]={str(p):m.pin(m.ordinary(p)) for p in files};assert report["inputs_after"]==before
state=json.loads(pathlib.Path(r["service_argv"][1]).read_bytes())["state_dir"]
jobs=pathlib.Path(state)/"jobs";report["job_files_after"]=sorted(p.name for p in jobs.iterdir()) if jobs.exists() else []
trace=(root/"startup.trace").read_bytes();report["trace"]=m.pin(trace)
(root/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
print(json.dumps({"report":report,"trace_tail":trace.decode(errors="replace").splitlines()[-75:]},sort_keys=True))
