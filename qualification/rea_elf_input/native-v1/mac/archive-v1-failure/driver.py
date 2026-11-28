# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Data-only full originals archive and independent readback; no native products run."""
from pathlib import Path
import ast,hashlib,json,os,shlex,signal,subprocess,sys,tarfile,time,traceback
B=Path("/Users/qianqi/work/hia-runtime-durable-requests-20261128-2ac5")
Q=B/"qualification/rea-elf-input-complete-originals-v1"
os.umask(0o077);Q.mkdir(mode=0o700,exist_ok=False);(Q/"driver.py").write_bytes(Path(__file__).read_bytes())
REMOTE="from pathlib import Path\nimport gzip,hashlib,json,os,stat,sys,tarfile,time,traceback\nD=Path(\"/home/qian-qi/hia-runtime-rea-pure-input-v1-20261128-2ac5\")\nC=Path(\"/home/qian-qi/hia-runtime-rea-public-envelope-reference-v1-20261128-2ac5\")\nO=Path(\"/home/qian-qi/hia-runtime-rea-pure-input-complete-v1-20261128-2ac5\")\nos.umask(0o077);O.mkdir(mode=0o700,exist_ok=False);(O/\"driver.py\").write_text(sys.argv[1])\nsha=lambda data:hashlib.sha256(data).hexdigest()\ndef identity(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]\ndef file_pin(p):\n before=p.lstat();assert stat.S_ISREG(before.st_mode),str(p)\n h=hashlib.sha256();n=0\n with p.open(\"rb\")as stream:\n  assert identity(os.fstat(stream.fileno()))==identity(before)\n  for chunk in iter(lambda:stream.read(1<<20),b\"\"):h.update(chunk);n+=len(chunk)\n  assert identity(os.fstat(stream.fileno()))==identity(before)\n assert n==before.st_size and identity(p.lstat())==identity(before)\n return {\"bytes\":n,\"sha256\":h.hexdigest(),\"mode\":stat.S_IMODE(before.st_mode),\"identity\":identity(before)}\nclass HashReader:\n def __init__(self,stream):self.stream=stream;self.hash=hashlib.sha256();self.size=0\n def read(self,n=-1):\n  raw=self.stream.read(n);self.hash.update(raw);self.size+=len(raw);return raw\nstarted=time.monotonic();result={}\ntry:\n terminal=json.loads((D/\"terminal.json\").read_bytes());assert terminal[\"state\"]==\"PASS\"and terminal[\"cases\"]==902\n assert terminal[\"native\"][\"observations\"]==922 and terminal[\"native\"][\"controls\"]==87\n assert terminal[\"complete_readback\"][\"state\"]==\"PASS_COMPLETE_READBACK\"\n original=json.loads((D/\"original-source-final.json\").read_bytes());assert len(original)==5502\n sources=[];dirs={}\n for tag,root in ((\"actual\",D),(\"original-build\",C/\"pure-original-build-v1\")):\n  for p in sorted(root.rglob(\"*\")):\n   rel=p.relative_to(root).as_posix()\n   if p.is_dir():\n    assert stat.S_ISDIR(p.lstat().st_mode),str(p)\n    dirs[tag+\"/\"+rel]={\"mode\":stat.S_IMODE(p.lstat().st_mode),\"identity\":identity(p.lstat())}\n   else:sources.append((tag+\"/\"+rel,p))\n for rel,record in sorted(original.items()):\n  p=C/\"original-project\"/rel;assert file_pin(p)==record,rel;sources.append((\"original-source/\"+rel,p))\n rows=[];unique={}\n for logical,p in sources:\n  pin=file_pin(p);rows.append({\"path\":logical,\"source_path\":str(p),**pin})\n  if pin[\"sha256\"]not in unique:unique[pin[\"sha256\"]]=(p,pin)\n  else:assert unique[pin[\"sha256\"]][1][\"bytes\"]==pin[\"bytes\"]\n manifest={\"schema\":\"hepta.complete-original-cas.v1\",\"files\":rows,\"directories\":dirs,\n  \"scope\":\"All current pure Input qualification bytes, complete original Rust source files and original observer build records; upstream Rust build cache is a separately preserved construction domain.\",\n  \"cases\":902,\"observations\":922,\"controls\":87,\"frames\":10462,\"source_files\":5502,\n  \"input_component_source_sha256\":\"df433afaa06ef88d1e4a6a4cc329bd3c6b55f1e334f176dbd0508afc707924e6\",\n  \"paused_btree_v3_included\":False,\"public_worker_qualified\":False,\"whole_runtime_qualified\":False}\n payload=(json.dumps(manifest,sort_keys=True,separators=(\",\",\":\"))+\"\\n\").encode()\n (O/\"complete-manifest.json\").write_bytes(payload)\n archive=O/\"complete-originals.tar.gz\"\n with archive.open(\"xb\")as stream:\n  with gzip.GzipFile(filename=\"\",mode=\"wb\",fileobj=stream,compresslevel=1,mtime=0)as compressed:\n   with tarfile.open(fileobj=compressed,mode=\"w|\",format=tarfile.PAX_FORMAT)as tar:\n    import io\n    item=tarfile.TarInfo(\"complete-manifest.json\");item.size=len(payload);item.mode=0o400;tar.addfile(item,io.BytesIO(payload))\n    for digest,(p,pin)in sorted(unique.items()):\n     assert identity(p.lstat())==pin[\"identity\"]\n     item=tarfile.TarInfo(\"objects/\"+digest);item.size=pin[\"bytes\"];item.mode=0o400\n     with p.open(\"rb\")as incoming:\n      reader=HashReader(incoming);tar.addfile(item,reader)\n      assert reader.size==pin[\"bytes\"]and reader.hash.hexdigest()==digest\n     assert identity(p.lstat())==pin[\"identity\"]\n archive_pin=file_pin(archive);seen=set()\n with tarfile.open(archive,mode=\"r|gz\")as tar:\n  first=next(tar);assert first.name==\"complete-manifest.json\"and tar.extractfile(first).read()==payload\n  for item in tar:\n   assert item.isfile()and item.name.startswith(\"objects/\")\n   digest=item.name[8:];assert digest not in seen and digest in unique\n   with tar.extractfile(item)as incoming:\n    reader=HashReader(incoming)\n    while reader.read(1<<20):pass\n   assert reader.size==unique[digest][1][\"bytes\"]and reader.hash.hexdigest()==digest\n   seen.add(digest)\n assert seen==set(unique)\n for row in rows:assert file_pin(Path(row[\"source_path\"]))=={k:row[k]for k in(\"bytes\",\"sha256\",\"mode\",\"identity\")},row[\"path\"]\n for tag,root in ((\"actual\",D),(\"original-build\",C/\"pure-original-build-v1\")):\n  actual_names={tag+\"/\"+p.relative_to(root).as_posix()for p in root.rglob(\"*\")if not p.is_dir()}\n  assert actual_names=={logical for logical,p in sources if logical.startswith(tag+\"/\")}\n  for p in root.rglob(\"*\"):\n   if p.is_dir():assert identity(p.lstat())==dirs[tag+\"/\"+p.relative_to(root).as_posix()][\"identity\"]\n assert file_pin(archive)==archive_pin\n result={\"state\":\"PASS_COMPLETE_ARCHIVE\",\"files\":len(rows),\"objects\":len(unique),\"logical_bytes\":sum(row[\"bytes\"]for row in rows),\n  \"archive\":str(archive),\"archive_bytes\":archive_pin[\"bytes\"],\"archive_sha256\":archive_pin[\"sha256\"],\n  \"manifest_bytes\":len(payload),\"manifest_sha256\":sha(payload),\"elapsed\":time.monotonic()-started,\n  \"source_first_last_unchanged\":True,\"all_objects_full_readback\":True,\"native_gate_not_reexecuted\":True,\n  \"paused_btree_v3_included\":False}\nexcept BaseException:\n result={\"state\":\"FAIL\",\"traceback\":traceback.format_exc(),\"elapsed\":time.monotonic()-started};raise\nfinally:\n (O/\"terminal.json\").write_text(json.dumps(result,sort_keys=True,indent=2)+\"\\n\");print(json.dumps(result),flush=True)\n"
ast.parse(REMOTE);(Q/"remote-driver.py").write_text(REMOTE)
sha=lambda b:hashlib.sha256(b).hexdigest()
def digest_file(p):
 h=hashlib.sha256()
 with p.open("rb")as f:
  for part in iter(lambda:f.read(1<<20),b""):h.update(part)
 return h.hexdigest()
class HashReader:
 def __init__(self,stream):self.stream=stream;self.h=hashlib.sha256();self.size=0
 def read(self,n=-1):
  raw=self.stream.read(n);self.h.update(raw);self.size+=len(raw);return raw
def run(label,argv,budget):
 t=time.monotonic()
 with(Q/(label+".stdout")).open("xb")as o,(Q/(label+".stderr")).open("xb")as e:
  proc=subprocess.Popen(argv,stdout=o,stderr=e,start_new_session=True)
  try:code=proc.wait(timeout=budget)
  except subprocess.TimeoutExpired:os.killpg(proc.pid,signal.SIGKILL);proc.wait(timeout=3);raise
 row={"label":label,"argv":argv,"exit":code,"elapsed":time.monotonic()-t};commands.append(row);print(json.dumps({k:v for k,v in row.items()if k!="argv"}),flush=True)
 assert code==0,label
started=time.monotonic();commands=[];result={}
try:
 run("desktop-archive",["ssh","-o","BatchMode=yes","-o","ServerAliveInterval=15","desktop",
  shlex.join(["/usr/bin/python3","-I","-S","-B","-c",REMOTE,REMOTE])],300)
 remote=json.loads((Q/"desktop-archive.stdout").read_bytes())
 assert remote["state"]=="PASS_COMPLETE_ARCHIVE"and remote["native_gate_not_reexecuted"]
 archive=Q/"complete-originals.tar.gz"
 run("transfer",["scp","-q","-o","BatchMode=yes","desktop:"+remote["archive"],str(archive)],120)
 assert archive.stat().st_size==remote["archive_bytes"]and digest_file(archive)==remote["archive_sha256"]
 print(json.dumps({"state":"DESKTOP_DATA_COMPLETE","archive_bytes":remote["archive_bytes"]}),flush=True)
 helper=(B/"qualification/rea-elf-input-native-preparation-v2/bundle/hia_full_frame_capture.py").read_bytes()
 assert sha(helper)=="df7690907406dd68c79416adbe4da708c9fadb968963ef1a935b1295e683040b"
 ns={"__name__":"_pure_input_independent_frame_readback","__file__":str(Q/"captured-frame-reader.py")}
 (Q/"captured-frame-reader.py").write_bytes(helper);exec(compile(helper,ns["__file__"],"exec"),ns)
 unique={};seen=set();full_sha=hashlib.sha256();frames=logical=0
 with tarfile.open(archive,mode="r|gz")as tar:
  member=next(tar);assert member.name=="complete-manifest.json"
  manifest_raw=tar.extractfile(member).read();assert len(manifest_raw)==remote["manifest_bytes"]and sha(manifest_raw)==remote["manifest_sha256"]
  manifest=json.loads(manifest_raw);(Q/"complete-manifest.json").write_bytes(manifest_raw)
  assert len(manifest["files"])==remote["files"]
  for row in manifest["files"]:
   if row["sha256"]in unique:assert unique[row["sha256"]]==row["bytes"]
   unique[row["sha256"]]=row["bytes"]
  assert len(unique)==remote["objects"]
  frame_pin=next(row for row in manifest["files"]if row["path"]=="actual/native/full-frame-preimages.bin")
  assert frame_pin["bytes"]==212027014 and frame_pin["sha256"]=="f8f7e34eb44950429fc2ae61eb3e101dbbf4a489f28f9fbb749f53b0a9416b85"
  for member in tar:
   assert member.isfile()and member.mode==0o400 and member.name.startswith("objects/")
   key=member.name[8:];assert key in unique and key not in seen
   with tar.extractfile(member)as incoming:
    reader=HashReader(incoming)
    if key==frame_pin["sha256"]:
     for parts in ns["original_frames"](reader,6971648):
      for part in parts:full_sha.update(part);logical+=len(part)
      frames+=1
    else:
     while reader.read(1<<20):pass
   assert reader.size==unique[key]and reader.h.hexdigest()==key,key
   seen.add(key)
 assert seen==set(unique)
 assert frames==10462 and logical==3251972035
 assert full_sha.hexdigest()=="e53d90c3b9a5a27f669000f56ec29358dabfbf01ec619f1b34123b4a45290f9c"
 assert digest_file(archive)==remote["archive_sha256"]
 result={"state":"PASS_COMPLETE_INDEPENDENT_READBACK","archive":remote,"objects":len(seen),
  "full_original_frame_log_bytes":logical,"full_original_frame_log_sha256":full_sha.hexdigest(),"frames":frames,
  "all_original_bytes_retained":True,"all_current_reference_source_bytes_retained":5502,
  "all_native_images_retained":True,"no_native_gate_reexecuted":True,
  "paused_btree_v3_included":False,"commands":commands,"elapsed":time.monotonic()-started}
except BaseException:
 result={"state":"FAIL","commands":commands,"traceback":traceback.format_exc(),"elapsed":time.monotonic()-started};raise
finally:
 (Q/"terminal.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");print(json.dumps(result),flush=True)
