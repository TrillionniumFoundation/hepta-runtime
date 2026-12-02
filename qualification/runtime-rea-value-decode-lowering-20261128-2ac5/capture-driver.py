from pathlib import Path
import os,sys,json,hashlib,tarfile,gzip,stat,time
os.umask(0o022)
src=Path("/Users/qianqi/work/hia-runtime-rea-value-decode-lowering-20261128-2ac5")
out=src.parent/"hia-runtime-rea-value-decode-complete-custody-v1-20261128-2ac5";out.mkdir(mode=0o700,exist_ok=False)
(out/"driver.py").write_text(sys.argv[1]);sha=lambda b:hashlib.sha256(b).hexdigest();start=time.monotonic();manifest={}
paths=sorted(src.rglob("*"))
for p in paths:
 s=p.lstat();assert not stat.S_ISLNK(s.st_mode)
 if p.is_dir():continue
 assert stat.S_ISREG(s.st_mode)and s.st_nlink==1
 raw=p.read_bytes();manifest[p.relative_to(src).as_posix()]={"bytes":len(raw),"sha256":sha(raw),"mode":stat.S_IMODE(s.st_mode),"physical":{"device":s.st_dev,"inode":s.st_ino,"nlink":s.st_nlink,"mtime_ns":s.st_mtime_ns,"ctime_ns":s.st_ctime_ns}}
assert any(n.endswith("controls/terminal.json")for n in manifest)
mraw=(json.dumps(manifest,sort_keys=True,indent=2)+"\n").encode();(out/"manifest.json").write_bytes(mraw)
cap=out/"complete.tar.gz"
with cap.open("xb")as raw:
 with gzip.GzipFile(fileobj=raw,mode="wb",mtime=0,compresslevel=6)as gz:
  with tarfile.open(fileobj=gz,mode="w")as tar:
   for name in manifest:tar.add(src/name,arcname=name,recursive=False)
seen=set();total=0
with tarfile.open(cap,"r:gz")as tar:
 for member in tar:
  assert member.isfile()and member.name in manifest and member.name not in seen;seen.add(member.name)
  row=manifest[member.name];raw=tar.extractfile(member).read()
  assert len(raw)==member.size==row["bytes"]and sha(raw)==row["sha256"]and member.mode==row["mode"];total+=len(raw)
assert seen==set(manifest)
assert {p.relative_to(src).as_posix()for p in src.rglob("*")if p.is_file()}==set(manifest)
for name,row in manifest.items():
 p=src/name;s=p.lstat()
 assert sha(p.read_bytes())==row["sha256"]and s.st_size==row["bytes"]and stat.S_IMODE(s.st_mode)==row["mode"]
 assert {"device":s.st_dev,"inode":s.st_ino,"nlink":s.st_nlink,"mtime_ns":s.st_mtime_ns,"ctime_ns":s.st_ctime_ns}==row["physical"]
report={"status":"COMPLETE_CAPTURED_DECODE_LOWERING_WORKSPACE_BYTES_MODES_VERIFIED","captured_root":str(src),"files":len(manifest),"logical_bytes":total,"archive_bytes":cap.stat().st_size,"archive_sha256":sha(cap.read_bytes()),"manifest_bytes":len(mraw),"manifest_sha256":sha(mraw),"source_initial_and_final_physical_identity_equal":True,"seconds":time.monotonic()-start,"scope":"All files present in the completed independent decoder-lowering workspace before this capture. Original remote construction and private QA complete member sets are included through independently verified byte-and-mode transfers; subsequent new work is outside this frozen capture.","whole_runtime_qualified":False}
(out/"terminal.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps(report),flush=True)
