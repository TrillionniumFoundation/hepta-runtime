import gzip,hashlib,io,json,os,pathlib,stat,sys,tarfile,time,traceback
os.umask(0o077)
root=pathlib.Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1/stage8-frozen-maintenance-tools-v1")
out=root/"sandbox-source59-originals-archive-v1";out.mkdir(mode=0o700,exist_ok=False)
selected=["original-sandbox-two-case-syscall-trace-v1","original-sandbox-two-case-syscall-readback-v1","original-sandbox-two-case-profile-readback-v1","fixture-workspace-initialization-fix-v1","literal-deny-fix-independent-review-v1","original-sandbox-fixture-image-fixes-apply-v1","complete-source-binding-59-v1","original-sandbox-fixture-image-targeted-gate-v1","original-linux-sandbox-full-project-gate-v1","original-five-project-nextest-inventory-v1","original-five-projects-source59-gate-v1","original-five-projects-source59-failure-readback-v1","original-five-projects-source59-failure-readback-v2","hardlink-workspace-fixture-fix-v1"]
r={"schema":"hia.stage8.sandbox-source59-original-evidence-archive.v1","status":"HOLD","selected_roots":selected,"source_modified":False,"original_reports_modified":False,"models":0,"input_count_requests":0}
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def identity(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def need(v,m):
 if not v:raise ValueError(m)
def fullhash(p):
 h=hashlib.sha256()
 with p.open("rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()
started=time.monotonic_ns();members=[]
try:
 for name in selected:
  p=root/name;need(p.is_dir() and not p.is_symlink(),"selected root is absent or link")
  for item in sorted([p,*p.rglob("*")]):
   s=item.lstat();need(s.st_uid==os.getuid() and (stat.S_ISDIR(s.st_mode) or stat.S_ISREG(s.st_mode)),"unsupported original kind/owner")
   row={"input_path":str(item),"path":item.relative_to(root).as_posix(),"identity":identity(s),"mode":stat.S_IMODE(s.st_mode),"kind":"directory" if stat.S_ISDIR(s.st_mode) else "regular","bytes":s.st_size if stat.S_ISREG(s.st_mode) else 0}
   if row["kind"]=="regular":
    need(s.st_nlink==1,"unexpected original hardlink");row["sha256"]=fullhash(item)
   need(identity(item.lstat())==identity(s),"original changed during capture");members.append(row)
 for job in ["1a23dc4923e-e37d-6908","1a23ddb47a0-e37d-697d","1a23dde588b-e37d-698f","1a23ddf09a9-e37d-699a","1a23de3931c-e37d-69bf","1a23de77e2d-e37d-69da","1a23de9df5d-e37d-69ed","1a23df0c574-e37d-6a25","1a23df2079f-e37d-6a2c","1a23df47b02-e37d-6a3f"]:
  p=pathlib.Path("/home/qian-qi/.local/state/hepta-runtime-mac-worker/jobs")/job/"request.json";s=p.lstat()
  need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==os.getuid(),"durable request custody")
  raw=p.read_bytes();need(identity(p.lstat())==identity(s),"durable request changed")
  members.append({"input_path":str(p),"path":"durable-requests/"+job+".request.json","identity":identity(s),"mode":stat.S_IMODE(s.st_mode),"kind":"regular","bytes":len(raw),"sha256":sha(raw)})
 paths=[m["path"] for m in members];need(len(paths)==len(set(paths)),"duplicate archive path")
 index={"schema":"hia.stage8.complete-original-evidence-index.v1","source_root":str(root),"members":members}
 ib=(json.dumps(index,sort_keys=True,indent=2)+"\n").encode();(out/"INDEX.json").write_bytes(ib)
 archive=out/"ORIGINALS.tar.gz"
 with archive.open("xb") as raw:
  with gzip.GzipFile(filename="",fileobj=raw,mode="wb",mtime=0,compresslevel=6) as gz:
   with tarfile.open(fileobj=gz,mode="w|",format=tarfile.PAX_FORMAT) as tar:
    first=tarfile.TarInfo("INDEX.json");first.size=len(ib);first.mode=0o400;first.mtime=0;tar.addfile(first,io.BytesIO(ib))
    for row in members:
     p=pathlib.Path(row["input_path"]);need(identity(p.lstat())==row["identity"],"original identity before archive changed")
     ti=tarfile.TarInfo("originals/"+row["path"]);ti.mode=row["mode"];ti.uid=row["identity"][4];ti.gid=row["identity"][5];ti.mtime=row["identity"][7]//1000000000
     if row["kind"]=="directory":ti.type=tarfile.DIRTYPE;tar.addfile(ti)
     else:
      b=p.read_bytes();need(len(b)==row["bytes"] and sha(b)==row["sha256"],"original bytes changed before archive");ti.size=len(b);tar.addfile(ti,io.BytesIO(b))
     need(identity(p.lstat())==row["identity"],"original changed while archiving")
 expected={"originals/"+x["path"]:x for x in members};observed=[]
 with archive.open("rb") as raw:
  with gzip.GzipFile(fileobj=raw,mode="rb") as gz:
   with tarfile.open(fileobj=gz,mode="r|") as tar:
    iterator=iter(tar);first=next(iterator);need(first.name=="INDEX.json" and first.isfile() and first.mode==0o400 and tar.extractfile(first).read()==ib,"index readback differs")
    for ti in iterator:
     need(ti.name in expected and ti.name not in observed,"unexpected/duplicate archive member")
     row=expected[ti.name];need(ti.mode==row["mode"] and ti.uid==row["identity"][4] and ti.gid==row["identity"][5] and ti.mtime==row["identity"][7]//1000000000,"original archive metadata differs")
     if row["kind"]=="directory":need(ti.isdir() and ti.size==0,"directory differs")
     else:
      need(ti.isfile() and ti.size==row["bytes"],"regular size/kind differs");f=tar.extractfile(ti);h=hashlib.sha256();count=0
      for b in iter(lambda:f.read(1<<20),b""):count+=len(b);h.update(b)
      need(count==row["bytes"] and h.hexdigest()==row["sha256"],"regular full-byte archive readback differs")
     observed.append(ti.name)
   while gz.read(1<<20):pass
 need(set(observed)==set(expected),"archive missing originals")
 for row in members:
  p=pathlib.Path(row["input_path"]);need(identity(p.lstat())==row["identity"],"original metadata changed")
  if row["kind"]=="regular":need(fullhash(p)==row["sha256"],"original bytes changed after full readback")
 parts=[]
 with archive.open("rb") as f:
  offset=0
  while True:
   b=f.read(393216)
   if not b:break
   path=out/("ORIGINALS.part-%03d"%len(parts));path.write_bytes(b);os.chmod(path,0o400)
   parts.append({"path":path.name,"offset":offset,"bytes":len(b),"sha256":sha(b),"git_blob":blob(b)});offset+=len(b)
 need(offset==archive.stat().st_size,"part length differs")
 concat=hashlib.sha256()
 for p in parts:concat.update((out/p["path"]).read_bytes())
 need(concat.hexdigest()==fullhash(archive),"part whole digest differs")
 r.update(status="PASS_ALL_ORIGINAL_FILES_AND_METADATA_FULL_ARCHIVE_READBACK",index={"bytes":len(ib),"sha256":sha(ib),"git_blob":blob(ib)},archive={"path":str(archive),"bytes":archive.stat().st_size,"sha256":fullhash(archive)},parts=parts,regular_files=sum(m["kind"]=="regular" for m in members),directories=sum(m["kind"]=="directory" for m in members),logical_bytes=sum(m["bytes"] for m in members),whole_gzip_eof_crc_read=True,original_bytes_and_metadata_before_after_equal=True,elapsed_ns=time.monotonic_ns()-started)
except BaseException as e:r["error"]={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
rb=(json.dumps(r,sort_keys=True,indent=2)+"\n").encode();(out/"REPORT.json").write_bytes(rb)
print(json.dumps({"path":str(out/"REPORT.json"),"bytes":len(rb),"sha256":sha(rb),**r},sort_keys=True),flush=True)
sys.exit(0 if r["status"].startswith("PASS_") else 1)
