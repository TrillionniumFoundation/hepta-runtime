from pathlib import Path
import ast,hashlib,importlib.metadata,json,os,platform,sys,time
SRC=Path("/workspace/scratch/51771058d29e/pending_sources/wsp_observable_q147_safe_antichain_20261215_5177_v1/source_v1")
ROOT=Path("/dev/shm/wsp_5177_q147_safe_antichain_v1")
def rec(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
t=time.monotonic();raw=(SRC/"SOURCE_SEAL.json").read_bytes()
assert rec(raw)=={"bytes":3547,"sha256":"8586c76f9f8510a053aca35c5da325cf41bdd59ff1f4c341c4cc5112f9596070"}
seal=json.loads(raw);assert {p.name for p in SRC.iterdir()}==set(seal["files"])|{"SOURCE_SEAL.json"}
files=[]
for name,pin in seal["files"].items():
 b=(SRC/name).read_bytes();assert rec(b)==pin,name
 if name.endswith(".py"):ast.parse(b,filename=name);files.append(name)
assert len(files)==11
profile=json.loads((SRC/"EXECUTION_PROFILE.json").read_bytes())
assert sys.version==profile["python"] and platform.machine()==profile["machine"] and list(platform.libc_ver())==profile["libc"]
assert rec(Path(profile["python_executable"]).read_bytes())==profile["python_elf"]
for x in profile["native_files"]:assert rec(Path(x["path"]).read_bytes())=={k:x[k] for k in ("bytes","sha256")}
for name,ver in profile["package_versions"].items():assert importlib.metadata.version(name)==ver
plan=json.loads((SRC/"PLAN.json").read_bytes());pins=json.loads((SRC/"INPUT_PINS.json").read_bytes())
for role,key in [("parent_gzip","parent_gzip"),("original_manifest","original_manifest"),("witness","witness")]:
 assert rec(Path(plan["paths"][role]).read_bytes())==pins[key],role
assert Path(plan["paths"]["private_zip"]).stat().st_size==pins["private_zip"]["bytes"]
cache=json.loads((SRC/"CACHE_BINDING.json").read_bytes())
for name in ("RESULTS.json","OUTPUT_MANIFEST.json"):assert rec((Path(cache["directory"])/name).read_bytes())==cache[name]
ROOT.mkdir(exist_ok=False);assert not Path(plan["paths"]["output"]).exists()
control=ROOT/"control";control.mkdir()
req=json.loads((SRC/"REQUEST_TEMPLATE.json").read_bytes())
req["source_seal"]=rec(raw)
req["status"]="MATERIALIZED_FIRST_LOCAL_DISPATCH_PENDING"
req["source_directory"]=str(SRC)
for key in ("inner_argv","outer_argv"):req[key]=[rec(raw)["sha256"] if x=="ROOT_FILL_FINAL_SEAL_SHA256" else x for x in req[key]]
assert req["outer_hard_deadline_seconds"]==180
assert rec(Path(req["outer_program"]["path"]).read_bytes())=={k:req["outer_program"][k] for k in ("bytes","sha256")}
req_raw=(json.dumps(req,sort_keys=True,indent=2)+"\n").encode()
(control/"ACTUAL_REQUEST.json").write_bytes(req_raw)
report={"schema":"root-safe-antichain-source-check-v1","status":"PASS","sealed_files":len(seal["files"]),"AST_files":files,
 "source_seal":rec(raw),"request":rec(req_raw),"elapsed_seconds":time.monotonic()-t,
 "source_imports":0,"LP":0,"DP":0,"model_H":0,"actual_arrays_decoded":0,
 "vendor_source_root":"legacy unused metadata only; no Python module references that PLAN path",
 "first_runtime":"original frozen local profile; cloud private input integration pending"}
(control/"SOURCE_STATIC_CHECK.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
print(json.dumps({"request":req,"static_check":report},sort_keys=True))
