import hashlib,importlib.util,json,os,pathlib,sys,time,traceback
os.umask(0o077)
own=pathlib.Path("/home/qian-qi/HeptaRuntimeTasks/hia-operator-initial-cwd-20261203-2c4ada-v1")
out=own/"native-service-initialize-v1";out.mkdir(mode=0o700)
component=pathlib.Path("/home/qian-qi/HeptaRuntimeTasks/hia-E-component-execution-20261203-2c4ada-v1/report.json")
raw=component.read_bytes();assert hashlib.sha256(raw).hexdigest()=="a98355338a8b5f3248e0620cc4d5456c7323c5d90aad12da65637358dbf7f5be";r=json.loads(raw)
observer=pathlib.Path("/home/qian-qi/HeptaRuntimeTasks/hia-E-component-observer-20261203-2c4ada-v1/tests/hia_current_native_component_diagnosis.py")
assert hashlib.sha256(observer.read_bytes()).hexdigest()=="1c586bbebed0d796a19f3e35258b925848b1a8c2e6917e1da97d3f28fe87a735"
sp=importlib.util.spec_from_file_location("observer",observer);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m)
runtime=pathlib.Path("/home/qian-qi/HeptaRuntimeTasks/hia-common-D6-R6-installed-20261203-2c4ada/runtime");hepta=runtime.with_name("hepta")
a=m.load_runtime(runtime,"hia_current_native_acceptance.py","79cd6acdc6a412152a8fc80cc12097d1122a57f0")
c=m.load_runtime(runtime,"hia_native_helper_mcp_integration.py","79cd6acdc6a412152a8fc80cc12097d1122a57f0")
pub=m.load_runtime(runtime,"hia_installed_public_jobs_integration.py","79cd6acdc6a412152a8fc80cc12097d1122a57f0")
packpath=own/"native-service-packer-v1/report.json";packraw=packpath.read_bytes();pack=json.loads(packraw)
assert pack["status"]=="NATIVE_SERVICE_PACKER_COMPONENT_PASS_PARENT_HOLD" and pack["original_pack_reproduces_actual_installed_service"] and pack["only_config_role_changed"]
assert pack["candidate_source"]=="3b95dce819d28addda3c232c971df5985c2f2c13" and pack["changed"]["service"]=={"bytes":9415990,"sha256":"cb006022123ef49ad6baeee8eb83f8815a7cb0caee4011541872b4d97607d802"}
candidate=own/"native-service-packer-v1/hia-mcp-service";assert m.pin(m.ordinary(candidate))==pack["changed"]["service"]
command=[str(candidate),*r["service_argv"][1:]]
env={k:v for k,v in c.clean_environment().items() if not k.startswith(("HIA_LOCAL_MCP_","HEPTA_RUNTIME_WORKER_","HEPTA_EFFECT_OWNER_"))};env["PYTHONDONTWRITEBYTECODE"]="1"
files=[pathlib.Path(x) for x in (r["parent_report"]["path"],r["parent_seal"]["path"],r["service_argv"][0],r["service_argv"][1],r["service_argv"][3])]+[candidate,packpath]
before={str(p):m.pin(m.ordinary(p)) for p in files}
installation=pathlib.Path(r["service_argv"][1]).parent
base=json.loads((installation.parent/"input-runtime-config.json").read_bytes())
catalog=(hepta/"docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json").read_bytes()
assert pub.installed_binding(installation,base,catalog)[3]==r["installed_binding"]
packet=b"".join(json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()+b"\n" for x in [
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"hia-agent-native-qualification","version":"1"}}},
{"jsonrpc":"2.0","method":"notifications/initialized","params":{}},
{"jsonrpc":"2.0","id":2,"method":"ping","params":{}}])
assert hashlib.sha256(packet).hexdigest()=="3f78abe39f644f746f91fcb0def393f60a5d311b466a7c43b56469b0510b474a"
report={"schema":"hia-operator-initial-cwd-native-service-initialize.v1","status":"HOLD","original_parent_status":"HOLD","whole_installation_qualified":False,"model_requests":0,"business_mcp_calls":0,"candidate_source":pack["candidate_source"],"original_product_sources":r["product_sources"],"service":m.pin(m.ordinary(candidate)),"native_packer_report":m.pin(packraw),"installed_binding":r["installed_binding"],"service_argv":command,"inputs_before":before}
try:
 report["command"]=a.capture_owned(["/usr/bin/strace","-f","-qq","-s","256","-e","trace=execve,execveat,open,openat,newfstatat,statx,fcntl,mmap,mprotect,close,exit,exit_group","-o",str(out/"startup.trace"),*command],out,"startup",cwd=hepta,env=env,timeout=180,packet=packet)
 sys.path.insert(0,str(hepta))
 from tools.hia_agent_native_transport import strict_jsonrpc_message
 stdout=(out/"startup.stdout").read_bytes()
 messages=[strict_jsonrpc_message(line) for line in stdout.splitlines() if line.strip()]
 assert len(messages)==2 and [x.get("id") for x in messages]==[1,2],messages
 assert all(x.get("jsonrpc")=="2.0" and "error" not in x and "result" in x for x in messages),messages
 init=messages[0]["result"]
 assert type(init.get("protocolVersion")) is str and isinstance(init.get("capabilities"),dict) and isinstance(init.get("serverInfo"),dict),init
 assert messages[1]["result"]=={},messages[1]
 report["messages"]=messages
 report["status"]="NATIVE_INITIALIZE_AND_PING_COMPONENT_PASS_PARENT_HOLD"
except BaseException as ex:
 report["failure"]={"type":type(ex).__name__,"message":str(ex),"traceback":traceback.format_exc()}
 if (out/"startup.command.json").exists():report["command"]=json.loads((out/"startup.command.json").read_bytes())
finally:
 report["inputs_after"]={str(p):m.pin(m.ordinary(p)) for p in files}
 report["original_inputs_unchanged"]=report["inputs_after"]==before
 assert report["original_inputs_unchanged"]
 state=json.loads(pathlib.Path(r["service_argv"][1]).read_bytes())["state_dir"]
 jobs=pathlib.Path(state)/"jobs";report["job_files_after"]=sorted(p.name for p in jobs.iterdir()) if jobs.exists() else []
 report["trace"]=m.pin((out/"startup.trace").read_bytes())
 (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
 print(json.dumps({key:value for key,value in report.items() if key not in ("inputs_before","inputs_after","installed_binding")},sort_keys=True))
 if report["status"]!="NATIVE_INITIALIZE_AND_PING_COMPONENT_PASS_PARENT_HOLD":raise SystemExit(1)
