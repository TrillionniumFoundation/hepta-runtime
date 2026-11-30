from pathlib import Path
import ast,hashlib,io,json,os,sys,tarfile,time
B=Path("/Users/qianqi/work/hia-runtime-durable-requests-20261128-2ac5")
P=B/"qualification/rea-elf-input-native-preparation-v1";Q=B/"qualification/rea-elf-input-native-preparation-v2"
os.umask(0o077);Q.mkdir(mode=0o700,exist_ok=False);(Q/"driver.py").write_bytes(Path(__file__).read_bytes())
sha=lambda b:hashlib.sha256(b).hexdigest()
before=json.loads((P/"terminal.json").read_bytes());assert before["state"]=="PASS_PREPARATION_ONLY"
bundle=(P/"inputs.tar").read_bytes();assert sha(bundle)==before["bundle_sha256"]
files={}
with tarfile.open(fileobj=io.BytesIO(bundle),mode="r:")as archive:
 for item in archive.getmembers():
  assert item.isfile();files[item.name]=archive.extractfile(item).read()
prior_manifest=json.loads(files.pop("input-manifest.json"))
assert set(files)==set(prior_manifest["files"])
for name,raw in files.items():assert len(raw)==prior_manifest["files"][name]["bytes"]and sha(raw)==prior_manifest["files"][name]["sha256"]
compiler_raw=(B/"pure-input-fixed-compiler-inputs.json").read_bytes()
assert sha(compiler_raw)=="b2da44b11eebd63311b669506e913c83e4501b9b37d48a90234d718a012ce355"
files["originals/compiler-inputs.json"]=compiler_raw
old=files["run-driver.py"].decode()
needle='    for relative in ("observer.py", "manifest.json", "hia_native_loader.py", "compiler.image.bin", "compiler.hepta"):\n        copy_bound(COMPILER / relative, "compiler/" + relative)\n'
replacement='    compiler_inputs_raw = bind(D / "originals/compiler-inputs.json")\n    assert SHA(compiler_inputs_raw) == "b2da44b11eebd63311b669506e913c83e4501b9b37d48a90234d718a012ce355"\n    compiler_inputs = json.loads(compiler_inputs_raw)\n    for relative in ("observer.py", "manifest.json", "hia_native_loader.py", "compiler.image.bin", "compiler.hepta"):\n        compiler_raw = copy_bound(COMPILER / relative, "compiler/" + relative)\n        assert len(compiler_raw) == compiler_inputs[relative]["bytes"] and SHA(compiler_raw) == compiler_inputs[relative]["sha256"], relative\n'
assert old.count(needle)==1
new=old.replace(needle,replacement);ast.parse(new)
assert new.replace(replacement,needle)==old
files["run-driver.py"]=new.encode()
files["originals/compiler-pin-inverse.json"]=(json.dumps({"schema":"hepta.runtime.pure-input-compiler-pin-successor.v1","old_sha256":sha(old.encode()),"new_sha256":sha(new.encode()),"exact_inverse":True,"change":"Bind the five exact compiler inputs supplied by the root actual construction receipt; native source/902/20/87/120/20/3 remain unchanged."},sort_keys=True,indent=2)+"\n").encode()
manifest={"schema":prior_manifest["schema"],"files":{name:{"bytes":len(data),"sha256":sha(data)}for name,data in sorted(files.items())},"native_execution":False}
files["input-manifest.json"]=(json.dumps(manifest,sort_keys=True,indent=2)+"\n").encode()
for name,data in files.items():
 path=Q/"bundle"/name;path.parent.mkdir(mode=0o700,parents=True,exist_ok=True);path.write_bytes(data);path.chmod(0o400)
with(Q/"inputs.tar").open("xb")as output:
 with tarfile.open(fileobj=output,mode="w",format=tarfile.PAX_FORMAT)as archive:
  for name,data in sorted(files.items()):
   item=tarfile.TarInfo(name);item.mode=0o400;item.size=len(data);item.mtime=0;item.uid=item.gid=0;item.uname=item.gname="";archive.addfile(item,io.BytesIO(data))
complete=(Q/"inputs.tar").read_bytes()
with tarfile.open(fileobj=io.BytesIO(complete),mode="r:")as archive:
 assert len(archive.getmembers())==len(files)
 for item in archive.getmembers():assert item.mode==0o400 and archive.extractfile(item).read()==files[item.name]
result={"state":"PASS_PREPARATION_ONLY","prior_preparation":before,"cases":902,"extra_lanes":20,"frame_controls":87,"files":len(files),"bundle_bytes":len(complete),"bundle_sha256":sha(complete),"input_manifest_sha256":sha(files["input-manifest.json"]),"remote_driver_sha256":sha(files["run-driver.py"]),"exact_compiler_inputs_sha256":sha(compiler_raw),"native_execution":False,"native_hia_qualified":False,"public_worker_qualified":False,"whole_runtime_qualified":False}
(Q/"terminal.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");print(json.dumps(result),flush=True)
