# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Data-only complete factory original full Cargo graph archive and independent readback."""
from pathlib import Path
import ast,hashlib,json,os,shlex,signal,stat,subprocess,tarfile,time,traceback
B=Path("/Users/qianqi/work/hia-runtime-durable-requests-20261128-2ac5")
Q=B/"qualification/rea-failure-factory-fullgraph-originals-v1"
REMOTE="from pathlib import Path\nimport gzip,hashlib,io,json,os,signal,stat,sys,tarfile,time,traceback\nW=Path(\"/home/qian-qi/hia-runtime-rea-failure-factory-original-v1-20261128-2ac5\")\nO=Path(\"/home/qian-qi/hia-runtime-rea-failure-factory-original-cas-v1-20261128-2ac5\")\nH=lambda b:hashlib.sha256(b).hexdigest()\nI=lambda s:[s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]\ndef pin(path):\n s=path.lstat();assert stat.S_ISREG(s.st_mode),str(path)\n fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW);h=hashlib.sha256();count=0\n try:\n  assert I(os.fstat(fd))==I(s)\n  while True:\n   part=os.read(fd,1<<20)\n   if not part:break\n   h.update(part);count+=len(part)\n  assert I(os.fstat(fd))==I(s) and I(path.lstat())==I(s)\n finally:os.close(fd)\n assert count==s.st_size\n return {\"bytes\":count,\"sha256\":h.hexdigest(),\"mode\":stat.S_IMODE(s.st_mode),\"identity\":I(s)}\ndef enumerate_tree():\n entries={}\n def visit(name,path):\n  s=path.lstat();row={\"source_path\":str(path),\"mode\":stat.S_IMODE(s.st_mode),\"identity\":I(s)}\n  if stat.S_ISDIR(s.st_mode):\n   row[\"kind\"]=\"directory\"\n   for child in sorted(os.scandir(path),key=lambda x:os.fsencode(x.name)):\n    visit(name+\"/\"+child.name,path/child.name)\n  elif stat.S_ISREG(s.st_mode):row.update(kind=\"file\",**pin(path))\n  elif stat.S_ISLNK(s.st_mode):\n   target=os.readlink(os.fsencode(path));row.update(kind=\"symlink\",target_hex=target.hex(),target_sha256=H(target))\n  else:raise AssertionError((\"unsupported original inode\",str(path),s.st_mode))\n  assert I(path.lstat())==I(s)\n  assert name not in entries;entries[name]=row\n visit(\"original-fullgraph\",W)\n return entries\nclass Reader:\n def __init__(self,f):self.f=f;self.h=hashlib.sha256();self.n=0\n def read(self,n=-1):\n  b=self.f.read(n);self.h.update(b);self.n+=len(b);return b\ndef timeout(signum,frame):raise TimeoutError(\"data-only complete fullgraph archive bound 1200 seconds\")\nos.umask(0o077);assert not os.path.lexists(O);O.mkdir(mode=0o700);(O/\"driver.py\").write_text(sys.argv[1])\nstart=time.monotonic();result={};signal.signal(signal.SIGALRM,timeout);signal.alarm(1200)\ntry:\n terminal=(W/\"qualification/terminal.json\").read_bytes()\n assert len(terminal)==3134 and H(terminal)==\"929e2c80a4b3a9cfb6a033de50560939c68b3a7ab2d837c44c8574319d74de45\"\n original=json.loads(terminal);assert original[\"state\"]==\"PASS\"\n entries=enumerate_tree();objects={}\n for name,row in entries.items():\n  if row[\"kind\"]==\"file\":\n   old=objects.setdefault(row[\"sha256\"],row);assert old[\"bytes\"]==row[\"bytes\"]\n required={\n  \"full_original_binary\":\"966ea52ab6b17c5f0fbc1f73f355f813ff95da7c9c74858f8e30f0d6a0607c25\",\n  \"actual_443_stdout\":\"941857be68d198ebc5f89ae99c839f9aef6c0368b4ed217099f3b69bfcd91599\",\n  \"actual_1440_stdout\":\"44e609e090883cac64ee1e7bd6d4a669d832d5137fa360cab98096630d07cd8c\",\n  \"actual_443_stdin\":\"9552857d4ac40e2f166e54aa15e3b3af0b0fc7babf0bf4fc3bd622e9c9a9143c\",\n  \"original_lock\":\"b868d2529f17dfb78ba390e078eb281a98d9850e4eaa12245739fec43ec97823\"}\n for role,key in required.items():assert key in objects,role\n for name in(\"original-project\",\"full-original-target\",\"original-cargo-home\",\"qualification\"):\n  assert entries[\"original-fullgraph/\"+name][\"kind\"]==\"directory\",name\n manifest={\"schema\":\"hepta.complete-fullgraph-cas.v1\",\"source_root\":str(W),\"entries\":entries,\n  \"objects\":{k:v[\"bytes\"]for k,v in objects.items()},\"required_complete_objects\":required,\n  \"scope\":\"Every original source, registry archive/source, target artifact, command and observation in the closed factory reference root.\",\n  \"original_execution_reused_without_replay\":True,\"native_execution\":False,\"paused_btree_v3_included\":False}\n raw=(json.dumps(manifest,sort_keys=True,separators=(\",\",\":\"))+\"\\n\").encode()\n (O/\"complete-manifest.json\").write_bytes(raw)\n print(json.dumps({\"state\":\"INPUTS_COMPLETE\",\"entries\":len(entries),\"objects\":len(objects),\n  \"logical_bytes\":sum(r[\"bytes\"]for r in entries.values()if r[\"kind\"]==\"file\")}),flush=True)\n archive=O/\"complete-originals.tar.gz\"\n with archive.open(\"xb\")as dest:\n  with gzip.GzipFile(filename=\"\",mode=\"wb\",fileobj=dest,compresslevel=1,mtime=0)as compressed:\n   with tarfile.open(fileobj=compressed,mode=\"w|\",format=tarfile.PAX_FORMAT)as tar:\n    item=tarfile.TarInfo(\"complete-manifest.json\");item.size=len(raw);item.mode=0o400;tar.addfile(item,io.BytesIO(raw))\n    for key,row in sorted(objects.items()):\n     path=Path(row[\"source_path\"]);assert I(path.lstat())==row[\"identity\"]\n     fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)\n     try:\n      assert I(os.fstat(fd))==row[\"identity\"]\n      with os.fdopen(fd,\"rb\",closefd=False)as stream:\n       reader=Reader(stream);item=tarfile.TarInfo(\"objects/\"+key);item.size=row[\"bytes\"];item.mode=0o400\n       tar.addfile(item,reader);assert reader.n==row[\"bytes\"]and reader.h.hexdigest()==key\n      assert I(os.fstat(fd))==row[\"identity\"]and I(path.lstat())==row[\"identity\"]\n     finally:os.close(fd)\n archivepin=pin(archive);seen=set()\n with tarfile.open(archive,mode=\"r|gz\")as tar:\n  it=iter(tar);first=next(it);assert first.isfile()and first.name==\"complete-manifest.json\"and first.mode==0o400\n  assert tar.extractfile(first).read()==raw\n  for item in it:\n   assert item.isfile()and item.mode==0o400 and item.name.startswith(\"objects/\")\n   key=item.name[8:];assert key in objects and key not in seen and item.size==objects[key][\"bytes\"]\n   with tar.extractfile(item)as stream:\n    reader=Reader(stream)\n    while reader.read(1<<20):pass\n   assert reader.n==item.size and reader.h.hexdigest()==key\n   seen.add(key)\n assert seen==set(objects)\n assert enumerate_tree()==entries\n assert pin(archive)==archivepin\n result={\"state\":\"PASS_COMPLETE_ORIGINAL_FULLGRAPH_CAS\",\"entries\":len(entries),\n  \"files\":sum(r[\"kind\"]==\"file\"for r in entries.values()),\"directories\":sum(r[\"kind\"]==\"directory\"for r in entries.values()),\n  \"symlinks\":sum(r[\"kind\"]==\"symlink\"for r in entries.values()),\"objects\":len(objects),\n  \"logical_bytes\":sum(r[\"bytes\"]for r in entries.values()if r[\"kind\"]==\"file\"),\n  \"unique_bytes\":sum(r[\"bytes\"]for r in objects.values()),\"archive\":str(archive),\"archive_pin\":archivepin,\n  \"manifest_bytes\":len(raw),\"manifest_sha256\":H(raw),\"source_first_last_bytes_modes_identity_equal\":True,\n  \"all_objects_readback\":True,\"required_complete_objects\":required,\"native_execution\":False,\n  \"paused_btree_v3_included\":False,\"data_only_budget_seconds\":1200,\"seconds\":time.monotonic()-start}\nexcept BaseException:\n result={\"state\":\"FAIL\",\"traceback\":traceback.format_exc(),\"native_execution\":False,\n  \"paused_btree_v3_included\":False,\"seconds\":time.monotonic()-start};raise\nfinally:\n signal.alarm(0)\n (O/\"terminal.json\").write_text(json.dumps(result,sort_keys=True,indent=2)+\"\\n\")\n print(json.dumps(result),flush=True)\n"
H=lambda b:hashlib.sha256(b).hexdigest()
I=lambda s:[s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def pin(path):
 s=path.lstat();assert stat.S_ISREG(s.st_mode)
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW);h=hashlib.sha256();n=0
 try:
  assert I(os.fstat(fd))==I(s)
  while True:
   b=os.read(fd,1<<20)
   if not b:break
   h.update(b);n+=len(b)
  assert I(os.fstat(fd))==I(s)and I(path.lstat())==I(s)
 finally:os.close(fd)
 assert n==s.st_size
 return {"bytes":n,"sha256":h.hexdigest(),"mode":stat.S_IMODE(s.st_mode),"identity":I(s)}
class Reader:
 def __init__(self,f):self.f=f;self.h=hashlib.sha256();self.n=0
 def read(self,n=-1):
  b=self.f.read(n);self.h.update(b);self.n+=len(b);return b
os.umask(0o077);assert not os.path.lexists(Q);Q.mkdir(mode=0o700)
(Q/"driver.py").write_bytes(Path(__file__).read_bytes());ast.parse(REMOTE);(Q/"remote-driver.py").write_text(REMOTE)
commands=[];started=time.monotonic();result={}
def run(label,argv,budget):
 begin=time.monotonic()
 with(Q/(label+".stdout")).open("xb")as out,(Q/(label+".stderr")).open("xb")as err:
  child=subprocess.Popen(argv,stdout=out,stderr=err,start_new_session=True)
  (Q/(label+".command.json")).write_text(json.dumps({"argv":argv,"pid":child.pid,"timeout_seconds":budget},sort_keys=True,indent=2)+"\n")
  timed=False
  try:rc=child.wait(timeout=budget)
  except subprocess.TimeoutExpired:timed=True;os.killpg(child.pid,signal.SIGKILL);rc=child.wait(timeout=3)
 row={"label":label,"exit":rc,"timed_out":timed,"seconds":time.monotonic()-begin};commands.append(row);print(json.dumps(row),flush=True)
 assert rc==0 and not timed,row
try:
 native=(B/"qualification/rea-failure-factory-native-run-v1/terminal.json").read_bytes()
 assert len(native)==7042 and H(native)=="f417838187aa2c47777ffb0bf50d61948347d7f20bdb8bf0977704977fee13b0"
 n=json.loads(native);assert n["state"]=="PASS"and n["native_hia_qualified"]and n["observations"]==457 and n["controls"]==96
 run("desktop-fullgraph-cas",["ssh","-o","BatchMode=yes","-o","ConnectTimeout=15","-o","ServerAliveInterval=15","desktop",
  shlex.join(["/usr/bin/python3","-I","-S","-B","-c",REMOTE,REMOTE])],1230)
 remote=json.loads((Q/"desktop-fullgraph-cas.stdout").read_bytes().split(b"\n")[-2])
 assert remote["state"]=="PASS_COMPLETE_ORIGINAL_FULLGRAPH_CAS"and remote["all_objects_readback"]and remote["native_execution"]is False
 archive=Q/"complete-originals.tar.gz"
 run("transfer",["scp","-q","-o","BatchMode=yes","-o","ConnectTimeout=15","desktop:"+remote["archive"],str(archive)],180)
 before=pin(archive);assert all(before[k]==remote["archive_pin"][k]for k in("bytes","sha256"))
 print(json.dumps({"state":"DESKTOP_DATA_TRANSFER_COMPLETE","bytes":before["bytes"],"sha256":before["sha256"]}),flush=True)
 seen=set();total=0
 with tarfile.open(archive,mode="r|gz")as tar:
  it=iter(tar);first=next(it);assert first.isfile()and first.name=="complete-manifest.json"and first.mode==0o400
  raw=tar.extractfile(first).read();assert len(raw)==remote["manifest_bytes"]and H(raw)==remote["manifest_sha256"]
  manifest=json.loads(raw);(Q/"complete-manifest.json").write_bytes(raw)
  assert manifest["schema"]=="hepta.complete-fullgraph-cas.v1"and len(manifest["entries"])==remote["entries"]
  objects=manifest["objects"];assert len(objects)==remote["objects"]
  for name,row in manifest["entries"].items():
   rel=Path(name);assert not rel.is_absolute()and all(x not in("",".","..")for x in rel.parts)
   if row["kind"]=="file":assert objects[row["sha256"]]==row["bytes"]
   elif row["kind"]=="symlink":assert H(bytes.fromhex(row["target_hex"]))==row["target_sha256"]
   else:assert row["kind"]=="directory"
  for item in it:
   assert item.isfile()and item.mode==0o400 and item.name.startswith("objects/")
   key=item.name[8:];assert key in objects and key not in seen and item.size==objects[key]
   with tar.extractfile(item)as stream:
    reader=Reader(stream)
    while reader.read(1<<20):pass
   assert reader.n==item.size and reader.h.hexdigest()==key
   seen.add(key);total+=reader.n
 assert seen==set(objects)and total==remote["unique_bytes"]
 assert pin(archive)==before
 result={"state":"PASS_COMPLETE_INDEPENDENT_FULLGRAPH_READBACK","scope":"complete original factory reference source/cache/target and all receipts",
  "remote":remote,"local_archive":before,"all_objects":len(seen),"unique_bytes":total,
  "all_bytes_modes_and_historical_physical_identities_retained":True,"source_first_last_equal":True,
  "native_execution":False,"factory_native_from_separate_gate":True,"paused_btree_v3_included":False,
  "commands":commands,"seconds":time.monotonic()-started}
except BaseException:
 result={"state":"FAIL","traceback":traceback.format_exc(),"native_execution":False,"commands":commands,"seconds":time.monotonic()-started};raise
finally:
 (Q/"terminal.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
 print(json.dumps(result),flush=True)
