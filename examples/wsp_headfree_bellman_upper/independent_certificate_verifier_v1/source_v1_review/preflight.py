from pathlib import Path
import ast,hashlib,json,os,sys,time
ROOT=Path("/dev/shm/wsp_5177_headfree_oracle64_verify_v1");SRC=ROOT/"source_v1"
def rec(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def save(n,x):
 b=(json.dumps(x,sort_keys=True,indent=2)+"\n").encode();(ROOT/"control"/n).write_bytes(b);return rec(b)
t=time.monotonic();raw=(SRC/"SOURCE_SEAL.json").read_bytes()
assert rec(raw)=={"bytes":2049,"sha256":"e874e63bed8c0b6106bd13f6da4c0f9a727c1456303922907bd9272722525e05"}
seal=json.loads(raw);assert {p.name for p in SRC.iterdir()}==set(seal["files"])|{"SOURCE_SEAL.json"}
checked=[]
for name,pin in seal["files"].items():
 b=(SRC/name).read_bytes();assert rec(b)==pin
 if name.endswith(".py"):ast.parse(b,filename=name);checked.append(name)
assert len(checked)==3
bind=json.loads((SRC/"BINDING_TEMPLATE.json").read_bytes())
bind["source_seal_sha256"]=rec(raw)["sha256"]
bind["producer_owner_result"]="/dev/shm/wsp_5177_headfree_oracle64_v1/control/OWNER_RESULT.json"
pins=json.loads((SRC/"PRODUCER_OUTPUT_PINS.json").read_bytes())
assert rec(Path(bind["producer_owner_result"]).read_bytes())==pins["producer_controls"]["OWNER_RESULT.json"]
for name in ("RESULTS.json","COMPLETE.json","MANIFEST.json"):
 assert rec((Path(bind["producer_evidence_root"])/name).read_bytes())==pins["producer_controls"][name]
assert Path(bind["original_private_zip"]).stat().st_size==26181794
assert not Path(bind["output"]).exists()
(ROOT/"control").mkdir(exist_ok=False)
exe=Path(bind["python_executable"]);er=rec(exe.read_bytes())
assert er=={"bytes":13363368,"sha256":"ffa91f4fb142089dcfe1b2b874ce8641ef1a6f55c2505b8a81ca687ed7b8e796"}
timeout=Path("/usr/bin/timeout");tr=rec(timeout.read_bytes())
assert tr=={"bytes":47984,"sha256":"6ca1891dfc0b05d7680770c2884c0391b92467c7bb6500a5c84677e6481739f1"}
runtime={"schema":"root-independent-verifier-observed-runtime-v1","observed_utc_epoch_ns":str(time.time_ns()),
 "python":sys.version,"executable":str(exe),"executable_identity":er,"os_uname":list(os.uname()),
 "affinity":sorted(os.sched_getaffinity(0)),"provider":"local","numeric_modules_imported":[]}
rr=save("RUNTIME_MANIFEST.json",runtime);br=save("ACTUAL_BINDING.json",bind)
inner=[str(exe),"-I","-B",str(SRC/"run_verify.py"),"--binding",str(ROOT/"control/ACTUAL_BINDING.json"),
 "--binding-sha256",br["sha256"],"--source-seal-sha256",rec(raw)["sha256"]]
req={"schema":"root-independent-headfree64-one-request-v1","request_id":"wsp-independent-headfree64-verifier-20261215-5177-v1",
 "source_directory":str(SRC),"source_seal":rec(raw),"binding":{"path":str(ROOT/"control/ACTUAL_BINDING.json"),**br},
 "runtime_manifest":rr,"python_executable_identity":er,"outer_program":{"path":str(timeout),**tr},
 "outer_argv":[str(timeout),"--signal=TERM","--kill-after=5s","115s",*inner],"cwd":str(ROOT),
 "output_directory":bind["output"],"external_hard_wall_seconds":120,"owner_wait_emergency_seconds":125,
 "scientific_dispatches":1,"retry":False,"prepared_before_dispatch":True}
rq=save("ACTUAL_REQUEST.json",req)
report={"status":"PASS","source_files":len(seal["files"])+1,"AST_modules":checked,"source_imports":0,
 "private_proof_decodes":0,"new_DP":0,"solver":0,"source_seal":rec(raw),"request":rq,
 "elapsed_seconds":time.monotonic()-t}
save("SOURCE_STATIC_CHECK.json",report)
print(json.dumps({"request":req,"static_check":report},sort_keys=True))
