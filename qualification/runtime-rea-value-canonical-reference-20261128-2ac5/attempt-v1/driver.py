from pathlib import Path
import os,sys,json,hashlib,subprocess,shlex,tarfile,stat,time
os.umask(0o022);q=Path("/Users/qianqi/work/hia-runtime-rea-value-canonical-reference-20261128-2ac5");out=q/"native-reference-transfer-v1";out.mkdir(mode=0o700,exist_ok=False)
remote=sys.argv[2];compile(remote,"remote.py","exec");(out/"driver.py").write_text(sys.argv[1]);(out/"remote.py").write_text(remote);sha=lambda b:hashlib.sha256(b).hexdigest();files={}
for name in ("dependency-projection.json","original-Cargo.lock","reference-Cargo.toml","reference.rs","canonical_reference.rs","original-worker-reply.gz"):
 raw=(q/name).read_bytes();files[name]={"hex":raw.hex(),"sha256":sha(raw)}
payload=json.dumps({"remote":remote,"files":files}).encode();(out/"payload.json").write_bytes(payload);cap=out/"reference.tar.gz";start=time.monotonic()
with cap.open("xb")as so,(out/"stderr").open("xb")as se:
 p=subprocess.run(["ssh","rog",shlex.join(["/usr/bin/python3","-B","-c",remote])],input=payload,stdout=so,stderr=se,timeout=900)
assert p.returncode==0,(out/"stderr").read_text()[-12000:]
stage=out/"extracted";stage.mkdir(mode=0o700);seen=set()
with tarfile.open(cap,"r:gz")as tar:
 for m in tar:
  assert m.isfile()and not m.name.startswith("/")and all(x not in (".","..")for x in Path(m.name).parts)and m.name not in seen;seen.add(m.name)
  raw=tar.extractfile(m).read();p=stage/m.name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw);p.chmod(m.mode)
manifest=json.loads((stage/"file-manifest.json").read_bytes());assert set(manifest)==seen-{"file-manifest.json"}
for name,row in manifest.items():
 p=stage/name;assert p.stat().st_size==row["bytes"]and sha(p.read_bytes())==row["sha256"]and stat.S_IMODE(p.stat().st_mode)==row["mode"]
report={"status":"FULL_CANONICAL_REFERENCE_FILES_BYTES_MODES_READ_BACK","files":len(seen),"capsule_bytes":cap.stat().st_size,"capsule_sha256":sha(cap.read_bytes()),"seconds":time.monotonic()-start,"reference":json.loads((stage/"terminal.json").read_bytes())}
(out/"terminal.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps(report),flush=True)
