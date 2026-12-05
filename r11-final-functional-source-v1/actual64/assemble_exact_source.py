from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import base64,hashlib,json,os,subprocess,sys,time
started=time.monotonic();os.umask(0o022)
root=Path("/home/alex/HeptaRuntimeTasks/hia-r11-input-overlap-source-controls-a0c846c577cc-v5");root.mkdir(mode=0o700)
nodes=json.loads("{\"candidate/parallel_reader.py\":\"3b8f9d465ed53819d48b3a5c2f919331261d993d\",\"candidate/reader_profile.py\":\"9594d283fc23d1724f3919ba223ac8b19323c607\",\"candidate/gate_contract.py\":\"185be9779860b42067dcb62d8878175e9edbd2b1\",\"candidate/plan.json\":\"fe70609007ce198d24ba023a87e72f9f96fb04d8\",\"candidate/artifact_transport.py\":\"279d5c6c51a8d176c0a93d5e4b12a74002f5cd8b\",\"candidate/inputs.py\":\"db1efef360eadad4fa1d7c5a52de6c3a4f0b9631\",\"candidate/gate.py\":\"91fd3d461e326a03de7948047ddff6e7be2912a6\",\"candidate/manifest.json\":\"c372da5c923035402d1940d6d69d8651c17166bb\",\"candidate/test_gate_current.py\":\"fa858db8c3be52d71966292775daee0fa88a1ea5\",\"test_inputs.py\":\"499b865ad6a46f74f702eaf644bf9b2c1467e89d\",\"source_pair_helper.py\":\"92479ea9cf1ba2763644d2873892698fdfab5e13\",\"owner.py\":\"74a9bf1c8a63fbd423b60e27a57208923d4d9984\",\"reference/hia_native_prepare.py\":\"74a9bf1c8a63fbd423b60e27a57208923d4d9984\",\"reference/hia_native_observer_pipeline.py\":\"038576907c8eca72ed76cf712cdb20820c712ffb\",\"run_input_controls.py\":\"c36ed6cc7ff7c9c1d80543434270f96b1f2e451d\",\"reference/current-workflow.yml\":\"a4abe090eef44309d1e1ef132e61abe4d6b79c47\",\"reference/current-normalizer.py\":\"73435527bf89977bfb94d4e2e69b946a888a20de\",\"reference/transport_original_artifact.py\":\"5c167fdfd70349084ea97e5d51a92691836716a0\"}")
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def get(item):
 name,sha=item
 p=subprocess.run(["/usr/bin/gh","api","repos/TrillionniumFoundation/hepta-runtime/git/blobs/"+sha],capture_output=True,timeout=30,check=True)
 data=json.loads(p.stdout);assert data["sha"]==sha and data["encoding"]=="base64"
 raw=base64.b64decode(data["content"]);assert pin(raw)["git_blob"]==sha
 return name,raw
with ThreadPoolExecutor(max_workers=4) as pool:raws=dict(pool.map(get,sorted(nodes.items())))
for name,raw in sorted(raws.items()):
 target=root/name;target.parent.mkdir(parents=True,exist_ok=True)
 with target.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
 target.chmod(0o644);assert target.read_bytes()==raw
 if name.endswith(".py"):compile(raw,str(target),"exec",dont_inherit=True,optimize=0)
manifest=json.loads(raws["candidate/manifest.json"])
assert all(pin(raws["candidate/"+name])==wanted for name,wanted in manifest["files"].items())
report={"status":"SOURCE_ASSEMBLY_COMPLETE","source_only":True,"native_executed":False,"tests_executed":False,"python":sys.version,"files":{n:pin(b) for n,b in raws.items()},"elapsed_seconds":time.monotonic()-started}
body=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode()
with (root/"assembly-report.json").open("xb") as f:f.write(body);f.flush();os.fsync(f.fileno())
print(json.dumps({"root":str(root),"files":len(raws),"report":pin(body),"elapsed_seconds":report["elapsed_seconds"]}),flush=True)
