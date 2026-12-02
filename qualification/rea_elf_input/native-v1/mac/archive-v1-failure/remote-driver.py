from pathlib import Path
import gzip,hashlib,json,os,stat,sys,tarfile,time,traceback
D=Path("/home/qian-qi/hia-runtime-rea-pure-input-v1-20261128-2ac5")
C=Path("/home/qian-qi/hia-runtime-rea-public-envelope-reference-v1-20261128-2ac5")
O=Path("/home/qian-qi/hia-runtime-rea-pure-input-complete-v1-20261128-2ac5")
os.umask(0o077);O.mkdir(mode=0o700,exist_ok=False);(O/"driver.py").write_text(sys.argv[1])
sha=lambda data:hashlib.sha256(data).hexdigest()
def identity(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def file_pin(p):
 before=p.lstat();assert stat.S_ISREG(before.st_mode),str(p)
 h=hashlib.sha256();n=0
 with p.open("rb")as stream:
  assert identity(os.fstat(stream.fileno()))==identity(before)
  for chunk in iter(lambda:stream.read(1<<20),b""):h.update(chunk);n+=len(chunk)
  assert identity(os.fstat(stream.fileno()))==identity(before)
 assert n==before.st_size and identity(p.lstat())==identity(before)
 return {"bytes":n,"sha256":h.hexdigest(),"mode":stat.S_IMODE(before.st_mode),"identity":identity(before)}
class HashReader:
 def __init__(self,stream):self.stream=stream;self.hash=hashlib.sha256();self.size=0
 def read(self,n=-1):
  raw=self.stream.read(n);self.hash.update(raw);self.size+=len(raw);return raw
started=time.monotonic();result={}
try:
 terminal=json.loads((D/"terminal.json").read_bytes());assert terminal["state"]=="PASS"and terminal["cases"]==902
 assert terminal["native"]["observations"]==922 and terminal["native"]["controls"]==87
 assert terminal["complete_readback"]["state"]=="PASS_COMPLETE_READBACK"
 original=json.loads((D/"original-source-final.json").read_bytes());assert len(original)==5502
 sources=[];dirs={}
 for tag,root in (("actual",D),("original-build",C/"pure-original-build-v1")):
  for p in sorted(root.rglob("*")):
   rel=p.relative_to(root).as_posix()
   if p.is_dir():
    assert stat.S_ISDIR(p.lstat().st_mode),str(p)
    dirs[tag+"/"+rel]={"mode":stat.S_IMODE(p.lstat().st_mode),"identity":identity(p.lstat())}
   else:sources.append((tag+"/"+rel,p))
 for rel,record in sorted(original.items()):
  p=C/"original-project"/rel;assert file_pin(p)==record,rel;sources.append(("original-source/"+rel,p))
 rows=[];unique={}
 for logical,p in sources:
  pin=file_pin(p);rows.append({"path":logical,"source_path":str(p),**pin})
  if pin["sha256"]not in unique:unique[pin["sha256"]]=(p,pin)
  else:assert unique[pin["sha256"]][1]["bytes"]==pin["bytes"]
 manifest={"schema":"hepta.complete-original-cas.v1","files":rows,"directories":dirs,
  "scope":"All current pure Input qualification bytes, complete original Rust source files and original observer build records; upstream Rust build cache is a separately preserved construction domain.",
  "cases":902,"observations":922,"controls":87,"frames":10462,"source_files":5502,
  "input_component_source_sha256":"df433afaa06ef88d1e4a6a4cc329bd3c6b55f1e334f176dbd0508afc707924e6",
  "paused_btree_v3_included":False,"public_worker_qualified":False,"whole_runtime_qualified":False}
 payload=(json.dumps(manifest,sort_keys=True,separators=(",",":"))+"\n").encode()
 (O/"complete-manifest.json").write_bytes(payload)
 archive=O/"complete-originals.tar.gz"
 with archive.open("xb")as stream:
  with gzip.GzipFile(filename="",mode="wb",fileobj=stream,compresslevel=1,mtime=0)as compressed:
   with tarfile.open(fileobj=compressed,mode="w|",format=tarfile.PAX_FORMAT)as tar:
    import io
    item=tarfile.TarInfo("complete-manifest.json");item.size=len(payload);item.mode=0o400;tar.addfile(item,io.BytesIO(payload))
    for digest,(p,pin)in sorted(unique.items()):
     assert identity(p.lstat())==pin["identity"]
     item=tarfile.TarInfo("objects/"+digest);item.size=pin["bytes"];item.mode=0o400
     with p.open("rb")as incoming:
      reader=HashReader(incoming);tar.addfile(item,reader)
      assert reader.size==pin["bytes"]and reader.hash.hexdigest()==digest
     assert identity(p.lstat())==pin["identity"]
 archive_pin=file_pin(archive);seen=set()
 with tarfile.open(archive,mode="r|gz")as tar:
  first=next(tar);assert first.name=="complete-manifest.json"and tar.extractfile(first).read()==payload
  for item in tar:
   assert item.isfile()and item.name.startswith("objects/")
   digest=item.name[8:];assert digest not in seen and digest in unique
   with tar.extractfile(item)as incoming:
    reader=HashReader(incoming)
    while reader.read(1<<20):pass
   assert reader.size==unique[digest][1]["bytes"]and reader.hash.hexdigest()==digest
   seen.add(digest)
 assert seen==set(unique)
 for row in rows:assert file_pin(Path(row["source_path"]))=={k:row[k]for k in("bytes","sha256","mode","identity")},row["path"]
 for tag,root in (("actual",D),("original-build",C/"pure-original-build-v1")):
  actual_names={tag+"/"+p.relative_to(root).as_posix()for p in root.rglob("*")if not p.is_dir()}
  assert actual_names=={logical for logical,p in sources if logical.startswith(tag+"/")}
  for p in root.rglob("*"):
   if p.is_dir():assert identity(p.lstat())==dirs[tag+"/"+p.relative_to(root).as_posix()]["identity"]
 assert file_pin(archive)==archive_pin
 result={"state":"PASS_COMPLETE_ARCHIVE","files":len(rows),"objects":len(unique),"logical_bytes":sum(row["bytes"]for row in rows),
  "archive":str(archive),"archive_bytes":archive_pin["bytes"],"archive_sha256":archive_pin["sha256"],
  "manifest_bytes":len(payload),"manifest_sha256":sha(payload),"elapsed":time.monotonic()-started,
  "source_first_last_unchanged":True,"all_objects_full_readback":True,"native_gate_not_reexecuted":True,
  "paused_btree_v3_included":False}
except BaseException:
 result={"state":"FAIL","traceback":traceback.format_exc(),"elapsed":time.monotonic()-started};raise
finally:
 (O/"terminal.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");print(json.dumps(result),flush=True)
