from pathlib import Path
import hashlib,json,os,stat,sys,tarfile,time,traceback
D=Path("/home/qian-qi/hia-runtime-rea-pure-input-v1-20261128-2ac5")
C=Path("/home/qian-qi/hia-runtime-rea-public-envelope-reference-v1-20261128-2ac5")
O=Path("/home/qian-qi/hia-runtime-rea-pure-input-complete-v1-20261128-2ac5")
N=Path("/home/qian-qi/hia-runtime-rea-pure-input-complete-readback-v2-20261128-2ac5")
ORIGINAL_DRIVER="from pathlib import Path\nimport gzip,hashlib,json,os,stat,sys,tarfile,time,traceback\nD=Path(\"/home/qian-qi/hia-runtime-rea-pure-input-v1-20261128-2ac5\")\nC=Path(\"/home/qian-qi/hia-runtime-rea-public-envelope-reference-v1-20261128-2ac5\")\nO=Path(\"/home/qian-qi/hia-runtime-rea-pure-input-complete-v1-20261128-2ac5\")\nos.umask(0o077);O.mkdir(mode=0o700,exist_ok=False);(O/\"driver.py\").write_text(sys.argv[1])\nsha=lambda data:hashlib.sha256(data).hexdigest()\ndef identity(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]\ndef file_pin(p):\n before=p.lstat();assert stat.S_ISREG(before.st_mode),str(p)\n h=hashlib.sha256();n=0\n with p.open(\"rb\")as stream:\n  assert identity(os.fstat(stream.fileno()))==identity(before)\n  for chunk in iter(lambda:stream.read(1<<20),b\"\"):h.update(chunk);n+=len(chunk)\n  assert identity(os.fstat(stream.fileno()))==identity(before)\n assert n==before.st_size and identity(p.lstat())==identity(before)\n return {\"bytes\":n,\"sha256\":h.hexdigest(),\"mode\":stat.S_IMODE(before.st_mode),\"identity\":identity(before)}\nclass HashReader:\n def __init__(self,stream):self.stream=stream;self.hash=hashlib.sha256();self.size=0\n def read(self,n=-1):\n  raw=self.stream.read(n);self.hash.update(raw);self.size+=len(raw);return raw\nstarted=time.monotonic();result={}\ntry:\n terminal=json.loads((D/\"terminal.json\").read_bytes());assert terminal[\"state\"]==\"PASS\"and terminal[\"cases\"]==902\n assert terminal[\"native\"][\"observations\"]==922 and terminal[\"native\"][\"controls\"]==87\n assert terminal[\"complete_readback\"][\"state\"]==\"PASS_COMPLETE_READBACK\"\n original=json.loads((D/\"original-source-final.json\").read_bytes());assert len(original)==5502\n sources=[];dirs={}\n for tag,root in ((\"actual\",D),(\"original-build\",C/\"pure-original-build-v1\")):\n  for p in sorted(root.rglob(\"*\")):\n   rel=p.relative_to(root).as_posix()\n   if p.is_dir():\n    assert stat.S_ISDIR(p.lstat().st_mode),str(p)\n    dirs[tag+\"/\"+rel]={\"mode\":stat.S_IMODE(p.lstat().st_mode),\"identity\":identity(p.lstat())}\n   else:sources.append((tag+\"/\"+rel,p))\n for rel,record in sorted(original.items()):\n  p=C/\"original-project\"/rel;assert file_pin(p)==record,rel;sources.append((\"original-source/\"+rel,p))\n rows=[];unique={}\n for logical,p in sources:\n  pin=file_pin(p);rows.append({\"path\":logical,\"source_path\":str(p),**pin})\n  if pin[\"sha256\"]not in unique:unique[pin[\"sha256\"]]=(p,pin)\n  else:assert unique[pin[\"sha256\"]][1][\"bytes\"]==pin[\"bytes\"]\n manifest={\"schema\":\"hepta.complete-original-cas.v1\",\"files\":rows,\"directories\":dirs,\n  \"scope\":\"All current pure Input qualification bytes, complete original Rust source files and original observer build records; upstream Rust build cache is a separately preserved construction domain.\",\n  \"cases\":902,\"observations\":922,\"controls\":87,\"frames\":10462,\"source_files\":5502,\n  \"input_component_source_sha256\":\"df433afaa06ef88d1e4a6a4cc329bd3c6b55f1e334f176dbd0508afc707924e6\",\n  \"paused_btree_v3_included\":False,\"public_worker_qualified\":False,\"whole_runtime_qualified\":False}\n payload=(json.dumps(manifest,sort_keys=True,separators=(\",\",\":\"))+\"\\n\").encode()\n (O/\"complete-manifest.json\").write_bytes(payload)\n archive=O/\"complete-originals.tar.gz\"\n with archive.open(\"xb\")as stream:\n  with gzip.GzipFile(filename=\"\",mode=\"wb\",fileobj=stream,compresslevel=1,mtime=0)as compressed:\n   with tarfile.open(fileobj=compressed,mode=\"w|\",format=tarfile.PAX_FORMAT)as tar:\n    import io\n    item=tarfile.TarInfo(\"complete-manifest.json\");item.size=len(payload);item.mode=0o400;tar.addfile(item,io.BytesIO(payload))\n    for digest,(p,pin)in sorted(unique.items()):\n     assert identity(p.lstat())==pin[\"identity\"]\n     item=tarfile.TarInfo(\"objects/\"+digest);item.size=pin[\"bytes\"];item.mode=0o400\n     with p.open(\"rb\")as incoming:\n      reader=HashReader(incoming);tar.addfile(item,reader)\n      assert reader.size==pin[\"bytes\"]and reader.hash.hexdigest()==digest\n     assert identity(p.lstat())==pin[\"identity\"]\n archive_pin=file_pin(archive);seen=set()\n with tarfile.open(archive,mode=\"r|gz\")as tar:\n  first=next(tar);assert first.name==\"complete-manifest.json\"and tar.extractfile(first).read()==payload\n  for item in tar:\n   assert item.isfile()and item.name.startswith(\"objects/\")\n   digest=item.name[8:];assert digest not in seen and digest in unique\n   with tar.extractfile(item)as incoming:\n    reader=HashReader(incoming)\n    while reader.read(1<<20):pass\n   assert reader.size==unique[digest][1][\"bytes\"]and reader.hash.hexdigest()==digest\n   seen.add(digest)\n assert seen==set(unique)\n for row in rows:assert file_pin(Path(row[\"source_path\"]))=={k:row[k]for k in(\"bytes\",\"sha256\",\"mode\",\"identity\")},row[\"path\"]\n for tag,root in ((\"actual\",D),(\"original-build\",C/\"pure-original-build-v1\")):\n  actual_names={tag+\"/\"+p.relative_to(root).as_posix()for p in root.rglob(\"*\")if not p.is_dir()}\n  assert actual_names=={logical for logical,p in sources if logical.startswith(tag+\"/\")}\n  for p in root.rglob(\"*\"):\n   if p.is_dir():assert identity(p.lstat())==dirs[tag+\"/\"+p.relative_to(root).as_posix()][\"identity\"]\n assert file_pin(archive)==archive_pin\n result={\"state\":\"PASS_COMPLETE_ARCHIVE\",\"files\":len(rows),\"objects\":len(unique),\"logical_bytes\":sum(row[\"bytes\"]for row in rows),\n  \"archive\":str(archive),\"archive_bytes\":archive_pin[\"bytes\"],\"archive_sha256\":archive_pin[\"sha256\"],\n  \"manifest_bytes\":len(payload),\"manifest_sha256\":sha(payload),\"elapsed\":time.monotonic()-started,\n  \"source_first_last_unchanged\":True,\"all_objects_full_readback\":True,\"native_gate_not_reexecuted\":True,\n  \"paused_btree_v3_included\":False}\nexcept BaseException:\n result={\"state\":\"FAIL\",\"traceback\":traceback.format_exc(),\"elapsed\":time.monotonic()-started};raise\nfinally:\n (O/\"terminal.json\").write_text(json.dumps(result,sort_keys=True,indent=2)+\"\\n\");print(json.dumps(result),flush=True)\n"
os.umask(0o077);N.mkdir(mode=0o700,exist_ok=False);(N/"driver.py").write_text(sys.argv[1])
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
 assert (O/"driver.py").read_bytes()==ORIGINAL_DRIVER.encode()
 old_terminal=json.loads((O/"terminal.json").read_bytes())
 assert old_terminal["state"]=="FAIL" and "TypeError: 'TarFile' object is not an iterator" in old_terminal["traceback"]
 old_state={name:file_pin(O/name)for name in("driver.py","terminal.json","complete-manifest.json","complete-originals.tar.gz")}
 payload=(O/"complete-manifest.json").read_bytes();manifest=json.loads(payload)
 assert manifest["schema"]=="hepta.complete-original-cas.v1"and manifest["cases"]==902
 assert manifest["observations"]==922 and manifest["controls"]==87 and manifest["source_files"]==5502
 assert manifest["input_component_source_sha256"]=="df433afaa06ef88d1e4a6a4cc329bd3c6b55f1e334f176dbd0508afc707924e6"
 assert manifest["paused_btree_v3_included"] is False
 rows=manifest["files"];dirs=manifest["directories"];unique={};logical_paths=set()
 for row in rows:
  assert row["path"]not in logical_paths;logical_paths.add(row["path"])
  logical=Path(row["path"]);assert not logical.is_absolute()and ".."not in logical.parts
  root={"actual":D,"original-build":C/"pure-original-build-v1","original-source":C/"original-project"}[logical.parts[0]]
  assert str(root.joinpath(*logical.parts[1:]))==row["source_path"]
  if row["sha256"]in unique:assert unique[row["sha256"]]==row["bytes"]
  unique[row["sha256"]]=row["bytes"]
 original=json.loads((D/"original-source-final.json").read_bytes());assert len(original)==5502
 for rel,record in original.items():
  row=next(r for r in rows if r["path"]=="original-source/"+rel)
  assert {k:row[k]for k in("bytes","sha256","mode","identity")}==record
 terminal=json.loads((D/"terminal.json").read_bytes())
 assert terminal["state"]=="PASS"and terminal["native"]["observations"]==922 and terminal["native"]["controls"]==87
 assert terminal["complete_readback"]["state"]=="PASS_COMPLETE_READBACK"
 archive=O/"complete-originals.tar.gz";archive_pin=old_state["complete-originals.tar.gz"];seen=set()
 with tarfile.open(archive,mode="r|gz")as tar:
  items=iter(tar);first=next(items)
  assert first.isfile()and first.mode==0o400 and first.name=="complete-manifest.json"and tar.extractfile(first).read()==payload
  for item in items:
   assert item.isfile()and item.mode==0o400 and item.name.startswith("objects/")
   digest=item.name[8:];assert digest not in seen and digest in unique
   with tar.extractfile(item)as incoming:
    reader=HashReader(incoming)
    while reader.read(1<<20):pass
   assert reader.size==unique[digest]and reader.hash.hexdigest()==digest
   seen.add(digest)
 assert seen==set(unique)
 for row in rows:
  assert file_pin(Path(row["source_path"]))=={k:row[k]for k in("bytes","sha256","mode","identity")},row["path"]
 for tag,root in(("actual",D),("original-build",C/"pure-original-build-v1")):
  actual_names={tag+"/"+p.relative_to(root).as_posix()for p in root.rglob("*")if not p.is_dir()}
  assert actual_names=={r["path"]for r in rows if r["path"].startswith(tag+"/")}
  actual_dirs={tag+"/"+p.relative_to(root).as_posix()for p in root.rglob("*")if p.is_dir()}
  assert actual_dirs=={k for k in dirs if k.startswith(tag+"/")}
  for key in actual_dirs:
   p=root/Path(key).relative_to(tag)
   assert identity(p.lstat())==dirs[key]["identity"]and stat.S_IMODE(p.lstat().st_mode)==dirs[key]["mode"]
 assert {name:file_pin(O/name)for name in old_state}==old_state
 result={"state":"PASS_COMPLETE_ARCHIVE","files":len(rows),"objects":len(unique),"logical_bytes":sum(row["bytes"]for row in rows),
  "archive":str(archive),"archive_bytes":archive_pin["bytes"],"archive_sha256":archive_pin["sha256"],
  "manifest_bytes":len(payload),"manifest_sha256":sha(payload),"elapsed":time.monotonic()-started,
  "source_first_last_unchanged":True,"all_objects_full_readback":True,"native_gate_not_reexecuted":True,
  "original_v1_failure_preserved":old_terminal,"original_v1_files_unchanged":old_state,"archive_not_recreated":True,
  "paused_btree_v3_included":False}
except BaseException:
 result={"state":"FAIL","traceback":traceback.format_exc(),"elapsed":time.monotonic()-started};raise
finally:
 (N/"terminal.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");print(json.dumps(result),flush=True)
