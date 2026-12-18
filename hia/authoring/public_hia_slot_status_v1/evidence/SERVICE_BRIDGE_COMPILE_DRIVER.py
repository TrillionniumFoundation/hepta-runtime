from pathlib import Path
import importlib.util,hashlib,json,sys,traceback
b=Path("/home/qian-qi/hia-full-a205-slot/full-v3");runtime=b/"runtime/hia";hepta=b/"Hepta"
out=b/"service-bridge-compile-v1";out.mkdir(mode=0o700,exist_ok=False)
def mod(name,path):
 sp=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m);return m
t=mod("slot_compile_transport",runtime/"authoring/public_hia_slot_status_v1/qualify_native.py")
loader,lp=t.admitted_loader(runtime,out);inputs=loader.Inputs()
t.admit_bootstrap(inputs,b/"bootstrap",inputs.read(hepta/"examples/hia_bootstrap/selfhost.hepta"))
sys.path.insert(0,str(hepta))
from tools import qualify_hia_selfhost as compiler
pin=lambda raw:{"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
f=b/"service-source-bridge-v2";sr=inputs.read(f/"SERVICE_SOURCE.json");source_report=json.loads(sr)
assert source_report["all_64_predecessor_authors_reproduced"] is True
manifest=json.loads(inputs.read(runtime/"native/public_hia_service_external_sources.json"))
roles={}
for role in ("http_session","bridge_provider","bridge_result"):
 row=source_report["outputs"][role];p=f/row["path"];raw=inputs.read(p);assert pin(raw)==row["source"];roles[role]=raw
jp="examples/hia_bootstrap/mcp_job_bridge_json.hepta"
roles["bridge_json"]=inputs.read(runtime/"authoring/public_hia_service_upstream"/jp)
assert pin(roles["bridge_json"])=={k:manifest["files"][jp][k] for k in ("bytes","sha256")}
rows={};errors={}
for role,raw in roles.items():
 d=out/role;d.mkdir();p=d/"source.hepta";p.write_bytes(raw)
 try:
  image,receipt=compiler.compile_stage(d,"native",b/"bootstrap/B3.image.bin",raw)
  row={"source":str(p),"source_sha256":pin(raw)["sha256"],"image":str(image),"image_sha256":pin(image.read_bytes())["sha256"],"compile_receipt":str(d/"native.receipt.json")}
  loaded=loader.Image(row,inputs);loaded.close();rows[role]=row
  print(json.dumps({"role":role,"status":"B3_COMPILED_UNEXECUTED","source":pin(raw),"image":pin(image.read_bytes())},sort_keys=True),flush=True)
 except BaseException as e:
  errors[role]={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
  print(json.dumps({"role":role,"status":"REFUSED","error":errors[role]},sort_keys=True),flush=True)
inputs.recheck()
report={"schema":"hepta.runtime.slot-service-bridge-compile.v1","status":"B3_COMPILED_UNEXECUTED" if not errors else "HOLD","sources":pin(sr),"images":rows,"errors":errors,"cold_qualified":False,"native_target_executed":False,"public_route_qualified":False}
(out/"REPORT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
raise SystemExit(bool(errors))
