# Pure source preparation only. No Btree or native execution.
from pathlib import Path
import ast, hashlib, json, stat, subprocess
B=Path("/Users/qianqi/work/hia-runtime-durable-requests-20261128-2ac5")
PAYLOAD=B/"rea-elf-input-source-payload-v1.json"
EXPECTED="b80c3315cf95a857315b5c9767a2b7ed889b28ecf663987c3b05d68e96459fb6"
OUT=B/"qualification/rea-elf-input-source-preparation-v1"
SHA=lambda x:hashlib.sha256(x).hexdigest()
def capture(p):
 s=p.lstat(); b=p.read_bytes(); t=p.lstat()
 ident=lambda a:(a.st_dev,a.st_ino,a.st_mode,a.st_nlink,a.st_size,a.st_mtime_ns,a.st_ctime_ns)
 if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or ident(s)!=ident(t) or len(b)!=s.st_size:raise ValueError(str(p))
 return b,ident(t)
OUT.mkdir(parents=True,exist_ok=False)
terminal={"scope":"pure ELF input source preparation only","native_execution":False,"btree_v3_executed":False}
try:
 raw,pid=capture(PAYLOAD)
 if SHA(raw)!=EXPECTED:raise ValueError("payload changed")
 spec=json.loads(raw); root=Path(spec["root"])
 head=subprocess.check_output(["git","rev-parse","HEAD"],cwd=root,text=True).strip()
 paused={}
 for p,pin in [
  (root/"scripts/durable_audit_redb_get_source.py.txt","54be6ec8c0cd12d5939bcbcfe2dfcad170e748af58ec1559d2de200d812b305e"),
  (root/"native/durable_audit_redb_get.hepta","7326f41a50ee16bdeeaf31addd5d2abdf68636fc5a98c243387eacbb33c73dc6"),
  (B/"run-redb-get-native-desktop-v3.py","fdacd2715e2d2ac6f2f852542af60a91b1764326c9339ef75a27343993cb52f1")]:
  data,identity=capture(p)
  if SHA(data)!=pin:raise ValueError("paused Btree pin differs: "+str(p))
  paused[str(p)]=(data,identity)
 destinations=list(spec["files"])+[r["path"]for r in spec["originals"]]+["authoring/rea_elf_input_v1/originals/source-manifest.json"]
 for rel in destinations:
  p=root/rel
  if not p.is_relative_to(root) or p.exists() or p.is_symlink():raise FileExistsError(p)
 captured={}
 for row in spec["originals"]:
  p=Path(row["source"]);value=capture(p)
  if len(value[0])!=row["bytes"] or SHA(value[0])!=row["sha256"]:raise ValueError("original changed: "+str(p))
  captured[str(p)]=value
 inventory=[]
 def publish(rel,raw):
  p=root/rel;p.parent.mkdir(parents=True,exist_ok=True)
  with p.open("xb")as f:f.write(raw)
  p.chmod(0o644)
  after,_=capture(p)
  if after!=raw:raise ValueError("source readback: "+rel)
  inventory.append({"path":rel,"bytes":len(raw),"sha256":SHA(raw),"mode":stat.S_IMODE(p.stat().st_mode)})
 for rel,text in spec["files"].items():publish(rel,text.encode())
 for row in spec["originals"]:publish(row["path"],captured[row["source"]][0])
 manifest={"schema":"hepta.runtime.rea-elf-input-original-source-manifest.v1",
  "original_runtime_commit":"abc9ecb95ee9538518ec3f36c47b881974107021",
  "files":[dict(path=r["path"],bytes=r["bytes"],sha256=r["sha256"],upstream_source=r["source"])for r in spec["originals"]],
  "numeric_dependency_sha256":"a5aacbce6e941acdfc2b34ebafaca2e75889e4d18368e166458c43b358d7fdb4",
  "native_execution":False,"native_hia_qualified":False,"public_worker_qualified":False,"whole_runtime_qualified":False}
 publish("authoring/rea_elf_input_v1/originals/source-manifest.json",(json.dumps(manifest,sort_keys=True,indent=2)+"\n").encode())
 for rel in ("scripts/author_rea_elf_input.py","scripts/rea_elf_input_cases.py","scripts/rea_elf_input_source.py.txt"):
  ast.parse((root/rel).read_bytes(),filename=str(root/rel))
 for path,value in captured.items():
  if capture(Path(path))!=value:raise ValueError("original source late change: "+path)
 for path,value in paused.items():
  if capture(Path(path))!=value:raise ValueError("paused Btree modified: "+path)
 if capture(PAYLOAD)!=(raw,pid):raise ValueError("payload late change")
 if subprocess.check_output(["git","rev-parse","HEAD"],cwd=root,text=True).strip()!=head:raise ValueError("head changed")
 terminal.update(status="PASS_SOURCE_PREPARATION",head=head,paths=len(inventory),btree_bytes_identity_unchanged=True)
 (OUT/"written-sources.json").write_text(json.dumps(inventory,sort_keys=True,indent=2)+"\n")
 (OUT/"original-source-manifest.json").write_bytes((root/"authoring/rea_elf_input_v1/originals/source-manifest.json").read_bytes())
 print(json.dumps(terminal,sort_keys=True),flush=True)
except BaseException as error:
 terminal.update(status="FAIL",error=type(error).__name__+": "+str(error));raise
finally:
 (OUT/"terminal.json").write_text(json.dumps(terminal,sort_keys=True,indent=2)+"\n")
