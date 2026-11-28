
from pathlib import Path
import hashlib,io,json,os,stat,subprocess,sys,tarfile,time
root=Path(sys.argv[1]);expected_bundle=sys.argv[2];expected_manifest=sys.argv[3]
os.umask(0o077)
assert root==Path("/home/qian-qi/hia-runtime-rea-pure-input-v1-20261128-2ac5")
assert not os.path.lexists(root)
raw=sys.stdin.buffer.read()
assert len(raw)==1392640 and hashlib.sha256(raw).hexdigest()==expected_bundle
files={}
with tarfile.open(fileobj=io.BytesIO(raw),mode="r:")as archive:
 for item in archive.getmembers():
  path=Path(item.name)
  assert item.isfile()and item.mode==0o400 and not path.is_absolute()and ".."not in path.parts
  assert item.name not in files
  content=archive.extractfile(item).read();assert len(content)==item.size;files[item.name]=content
assert len(files)==33
manifest_raw=files["input-manifest.json"]
assert hashlib.sha256(manifest_raw).hexdigest()==expected_manifest
manifest=json.loads(manifest_raw)
assert manifest["schema"]=="hepta.runtime.rea-elf-input-prepared-files.v1"
assert set(files)==set(manifest["files"])|{"input-manifest.json"}
for name,pin in manifest["files"].items():
 content=files[name];assert len(content)==pin["bytes"]and hashlib.sha256(content).hexdigest()==pin["sha256"]
root.mkdir(mode=0o700,exist_ok=False)
for name,content in files.items():
 target=root/name;target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
 fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
 try:
  with os.fdopen(fd,"wb",closefd=False)as out:out.write(content);out.flush()
  os.fsync(fd)
 finally:os.close(fd)
 assert target.read_bytes()==content
(root/"transport-inputs.tar").write_bytes(raw)
assert hashlib.sha256((root/"transport-inputs.tar").read_bytes()).hexdigest()==expected_bundle
started=time.time()
proc=subprocess.Popen(["/usr/bin/python3","-I","-S","-B",str(root/"run-driver.py"),str(root)])
record={"state":"STARTED","pid":proc.pid,"bootstrap_pid":os.getpid(),"started_unix":started,
        "bundle_sha256":expected_bundle,"files":len(files),"scope":"independent pure ELF input only"}
(root/"launch.json").write_text(json.dumps(record,sort_keys=True,indent=2)+"\n")
print(json.dumps(record),flush=True)
code=proc.wait()
(root/"launch-terminal.json").write_text(json.dumps({**record,"state":"TERMINAL","exit":code,"elapsed":time.time()-started},sort_keys=True,indent=2)+"\n")
raise SystemExit(code)
