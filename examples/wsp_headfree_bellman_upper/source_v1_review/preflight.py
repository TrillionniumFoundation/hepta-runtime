from pathlib import Path
import ast,hashlib,json,os,platform,sys,time
ROOT=Path("/dev/shm/wsp_5177_headfree_oracle64_v1")
SRC=ROOT/"source"
def rec(b): return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def save(p,obj):
 raw=(json.dumps(obj,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
 with p.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
 return rec(raw)
t=time.monotonic()
sealraw=(SRC/"SOURCE_SEAL.json").read_bytes()
assert rec(sealraw)=={"bytes":2523,"sha256":"fb62aa3cec6e780753f5f2393ead34fdeba31629b0bc13483f8bd657c418b9a2"}
seal=json.loads(sealraw)
assert {x.name for x in SRC.iterdir()}==set(seal["files"])|{"SOURCE_SEAL.json"}
asts=[]
for name,identity in seal["files"].items():
 raw=(SRC/name).read_bytes();assert rec(raw)==identity,name
 if name.endswith(".py"):ast.parse(raw,filename=name);asts.append(name)
assert len(asts)==9
control=ROOT/"control";control.mkdir(exist_ok=False)
exe=Path(sys.executable).resolve()
er=rec(exe.read_bytes())
assert er=={"bytes":13363368,"sha256":"ffa91f4fb142089dcfe1b2b874ce8641ef1a6f55c2505b8a81ca687ed7b8e796"}
assert tuple(sys.version_info[:3])==(3,12,16)
timeout=Path("/usr/bin/timeout")
tr=rec(timeout.read_bytes())
assert tr=={"bytes":47984,"sha256":"6ca1891dfc0b05d7680770c2884c0391b92467c7bb6500a5c84677e6481739f1"}
assert 0 in os.sched_getaffinity(0)
recover=Path("/dev/shm/wsp_5177_recovery_20261215_v1")
zip_path=recover/"PRIVATE_ORIGINALS.zip"
assert zip_path.stat().st_size==26181794
public=Path("/workspace/scratch/51771058d29e/pending_sources/wsp_new32_rog_execution_v2/evidence_archive_v1/public_originals")
assert public.is_dir()
out=ROOT/"headfree_oracle64_attempt_v1";assert not out.exists()
binding=json.loads((SRC/"BINDING_TEMPLATE.json").read_bytes())
binding.update(source_seal_sha256=rec(sealraw)["sha256"],runtime_profile="local_cpython31216",
 private_zip=str(zip_path),public_root=str(public),out_dir=str(out),
 python_executable=str(exe),python_executable_sha256=er["sha256"],cpu_id=0)
for role,name in [("witness","WITNESS_CERTIFICATE.json"),("plan","SELECTED_LABEL_PLAN.json")]:
 p=recover/"native_inputs"/"originals"/"private"/name
 assert rec(p.read_bytes())==binding["label_program"][role]["identity"]
 binding["label_program"][role]["path"]=str(p)
runtime={"schema":"root-observed-headfree64-local-runtime-v1","provider":"local",
 "observed_utc_epoch_ns":str(time.time_ns()),"python_executable":str(exe),"python_executable_identity":er,
 "python_version":list(sys.version_info[:3]),"python_version_text":sys.version,
 "os_uname":list(os.uname()),"libc":list(platform.libc_ver()),"available_cpu_affinity":sorted(os.sched_getaffinity(0)),
 "timeout_program":{"path":str(timeout),**tr},"scientific_packages_imported":[],
 "private_ZIP_preflight":"stat size only; authoritative full hash and selected member verification in the one scientific attempt",
 "cloud_preference":"formal Colab private-input integration remains unqualified; no current authorized-bound cloud scientific request",
 "first_selected_profile":"local_cpython31216","no_scientific_fallback":True}
runtime_ref=save(control/"RUNTIME_MANIFEST.json",runtime)
binding["execution_owner"]={"provider":"local","context_label":"wsp-headfree-bellman-oracle64-20261215-5177-v1",
 "runtime_identity":{"kind":"root_observed_runtime_manifest","sha256":runtime_ref["sha256"]}}
br=save(control/"ACTUAL_BINDING.json",binding)
inner=[str(exe),"-I","-B",str(SRC/"run_oracle.py"),"--binding",str(control/"ACTUAL_BINDING.json"),
 "--binding-sha256",br["sha256"],"--source-seal-sha256",rec(sealraw)["sha256"]]
request={"schema":"root-headfree64-one-dispatch-request-v1","request_id":"wsp-headfree-bellman-oracle64-20261215-5177-v1",
 "source_directory":str(SRC),"source_seal":rec(sealraw),"binding":{"path":str(control/"ACTUAL_BINDING.json"),**br},
 "runtime_manifest":runtime_ref,"python_executable_identity":er,"outer_program":{"path":str(timeout),**tr},
 "outer_argv":[str(timeout),"--signal=TERM","--kill-after=5s","115s",*inner],"cwd":str(ROOT),
 "output_directory":str(out),"external_hard_wall_seconds":120,"owner_wait_emergency_seconds":125,
 "scientific_dispatches":1,"retry":False,"prepared_before_dispatch":True}
rr=save(control/"ACTUAL_REQUEST.json",request)
receipt={"schema":"root-headfree64-source-static-check-v1","status":"PASS","sealed_files":len(seal["files"]),
 "AST_files":asts,"source_seal":rec(sealraw),"runtime_manifest":runtime_ref,"request":rr,"binding":br,
 "elapsed_seconds":time.monotonic()-t,"source_module_imports":0,"scientific_DP":0,"model_forwards":0,"solver":0}
sr=save(control/"SOURCE_STATIC_CHECK.json",receipt)
print(json.dumps({"static_check":receipt,"static_check_identity":sr,"request":request},sort_keys=True))
