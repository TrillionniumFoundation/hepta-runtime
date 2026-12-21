"""Exact official byte binding. No scientific imports."""
import hashlib,io,json,os,stat,zipfile
from pathlib import Path,PurePosixPath
COMMIT="996acb066e45753a0e597afefd0709a8b194ee98"
ARCHIVE={"bytes":239869,"sha256":"10bbde16d1b37e8399b750242e9d51ad618fe4ba24adb7fb65068530145827f3"}
MANIFEST={"bytes":13727,"sha256":"434aee20c8b0c8638e1a439a95440e7b3abe5bfe1bd5d2f2709dd1107a2b1bf4"}
CASES=(("churn","tests/fixtures/churn_split4",3333),
       ("credit_g","tests/fixtures/paper_programs/credit-g_split4",667),
       ("blood","tests/fixtures/paper_programs/blood-transfusion-service-center_split4",499))
def need(v,m):
 if not v:raise ValueError(m)
def pin(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def read_pin(path,expected):
 p=Path(path);need(p.is_absolute() and p.resolve()==p,"absolute stable pin path")
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 with os.fdopen(fd,"rb") as f:
  a=os.fstat(f.fileno());need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size==expected["bytes"],"regular exact-size pin")
  b=f.read(a.st_size+1);z=os.fstat(f.fileno())
 need(all(getattr(a,k)==getattr(z,k) for k in ("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns")),"stable original pin")
 need(pin(b)=={"bytes":expected["bytes"],"sha256":expected["sha256"]},"complete original pin")
 return b
def create(path,b):
 p=Path(path);p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
 fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 try:
  v=memoryview(b)
  while v:
   n=os.write(fd,v);need(n>0,"positive original write");v=v[n:]
  os.fsync(fd)
 finally:os.close(fd)
 read_pin(p,pin(b))
def materialize(archive,destination):
 raw=read_pin(archive,ARCHIVE);dst=Path(destination)
 need(dst.is_absolute() and dst.resolve()==dst and not dst.exists(),"fresh official namespace")
 dst.mkdir(mode=0o700)
 with zipfile.ZipFile(io.BytesIO(raw)) as z:
  infos=z.infolist();need(len(infos)==38 and len({x.filename for x in infos})==38,"fixed ZIP member count")
  mb=z.read("OFFICIAL37_MANIFEST.json");need(pin(mb)==MANIFEST,"complete official manifest")
  manifest=json.loads(mb);files=manifest["files"]
  need(manifest["commit"]==COMMIT and manifest["repository"]=="CORE-COgnitive-softwaRE-Labs/corewsp" and len(files)==37,"official commit and corpus")
  expected={x["path"]:x for x in files}
  need(len(expected)==37 and {x.filename for x in infos}==set(expected)|{"OFFICIAL37_MANIFEST.json"},"exact member namespace")
  total=0
  for info in infos:
   name=info.filename;rel=PurePosixPath(name)
   need(not rel.is_absolute() and ".." not in rel.parts and "\\" not in name and not info.is_dir(),"safe relative member")
   need(stat.S_IFMT(info.external_attr>>16) in (0,stat.S_IFREG),"regular original member")
   if name=="OFFICIAL37_MANIFEST.json":continue
   row=expected[name];need(info.file_size==row["bytes"]<=4194304,"bounded exact member")
   b=z.read(info);need(pin(b)=={"bytes":row["bytes"],"sha256":row["sha256"]},"member bytes")
   if row["kind"]=="official_git":
    need(hashlib.sha1(b"blob "+str(len(b)).encode()+bytes([0])+b).hexdigest()==row["git_blob_sha1"],"official Git blob")
   else:need(row["kind"]=="official_release_fixture","explicit fixture origin")
   create(dst/name,b);total+=len(b)
  need(total==220130,"complete original byte count")
 return manifest,{"official_commit":COMMIT,"archive":ARCHIVE,"manifest":MANIFEST,"logical_files":37,
                  "logical_bytes":total,"all_members_byte_verified":True,"target_imports_at_binding":0}
def verify_after(root,manifest):
 for row in manifest["files"]:read_pin(Path(root)/row["path"],row)
 paths=list(Path(root).rglob("*"));need(not any(p.is_symlink() for p in paths),"no linked official files")
 need(sorted(str(p.relative_to(root)) for p in paths if p.is_file())==sorted(x["path"] for x in manifest["files"]),"official namespace unchanged")
 return True

