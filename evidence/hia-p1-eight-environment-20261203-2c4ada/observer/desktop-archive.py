import hashlib,json,os,stat,sys,time,zipfile
from pathlib import Path
started=time.monotonic()
base=Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1/stage8-frozen-maintenance-tools-v1")
out=base/"root-eight-environment-evidence-v1"
out.mkdir(mode=0o700)
def ident(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def read(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd)
        if not stat.S_ISREG(a.st_mode) or a.st_uid!=os.getuid() or a.st_nlink!=1 or a.st_size>16777216:raise ValueError("source type/extent")
        data=b""
        while len(data)<a.st_size:
            b=os.read(fd,min(1048576,a.st_size-len(data)))
            if not b:raise ValueError("short input")
            data+=b
        if os.read(fd,1) or ident(os.fstat(fd))!=ident(a) or ident(os.stat(path,follow_symlinks=False))!=ident(a):raise ValueError("changed input")
        return data,ident(a)
    finally:os.close(fd)
def write(path,data):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb",closefd=False) as f:f.write(data);f.flush();os.fsync(f.fileno())
    finally:os.close(fd)
five=base/"root-five-config-original-evidence-v1";three=base/"root-three-sandbox-locale-controls-v1"
spec=[(five/"original-evidence.zip","five/original-evidence.zip"),(five/"ARCHIVE.json","five/ARCHIVE.json"),(five/"MANIFEST.json","five/MANIFEST.json"),(five/"CONTEXT.json","five/CONTEXT.json")]
dirs={}
for folder,subdirs,files in os.walk(three,followlinks=False):
    p=Path(folder);st=p.lstat()
    if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):raise ValueError("source directory")
    dirs[str(p)]=ident(st)
    for name in subdirs:
        if (p/name).is_symlink():raise ValueError("source symlink directory")
    for name in files:spec.append((p/name,"three/"+str((p/name).relative_to(three))))
if len(spec)>2000:raise ValueError("bounded original count")
rows=[];total=0
target=out/"original-evidence.zip"
with zipfile.ZipFile(target,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
    for path,name in sorted(spec,key=lambda x:x[1]):
        data,identity=read(path);total+=len(data)
        if total>67108864:raise ValueError("bounded original bytes")
        sha=hashlib.sha256(data).hexdigest()
        if name=="five/original-evidence.zip" and (len(data)!=1350850 or sha!="791b50f0eeccc11a8050602d586deb699536785ad27f8b9edd900393e424a08e"):raise ValueError("five pin")
        if name=="three/REPORT.json" and (len(data)!=33770 or sha!="52e7b491ab1754e8074d06429fdf9085be2e5792ec0477f3aa745c4bb9666706"):raise ValueError("three pin")
        zi=zipfile.ZipInfo(name,(1980,1,1,0,0,0));zi.compress_type=zipfile.ZIP_DEFLATED;zi.create_system=3;zi.external_attr=(identity[2]&0xffff)<<16
        z.writestr(zi,data,compress_type=zipfile.ZIP_DEFLATED,compresslevel=6)
        rows.append({"name":name,"source":str(path),"bytes":len(data),"sha256":sha,"identity":identity})
    manifest={"schema":"hia.original-eight-environment-evidence.v1","scope":"five private-TMPDIR config controls plus three C-locale sandbox controls; original failed full gate retained; no complete project qualification","files":rows,"source_directories":dirs}
    wire=(json.dumps(manifest,sort_keys=True,indent=2)+"\n").encode();z.writestr("MANIFEST.json",wire)
os.chmod(target,0o600)
for row in rows:
    data,identity=read(Path(row["source"]))
    if identity!=row["identity"] or len(data)!=row["bytes"] or hashlib.sha256(data).hexdigest()!=row["sha256"]:raise ValueError("final original changed")
for p,identity in dirs.items():
    if ident(Path(p).lstat())!=identity:raise ValueError("directory changed")
with zipfile.ZipFile(target) as z:
    if z.testzip() is not None or len(z.infolist())!=len(rows)+1:raise ValueError("ZIP CRC/count")
    expected={r["name"]:r for r in rows}
    for info in z.infolist():
        data=z.read(info)
        if info.filename=="MANIFEST.json":
            if data!=wire:raise ValueError("manifest bytes")
        else:
            row=expected.pop(info.filename)
            if len(data)!=row["bytes"] or hashlib.sha256(data).hexdigest()!=row["sha256"]:raise ValueError("member bytes")
    if expected:raise ValueError("missing member")
write(out/"MANIFEST.json",wire)
data=target.read_bytes()
report={"schema":"hia.original-eight-environment-evidence-readback.v1","status":"PASS_COMPLETE_ARCHIVE_READBACK","native_executions":0,"model_requests":0,"original_files":len(rows),"original_logical_bytes":total,"members":len(rows)+1,"archive":{"path":str(target),"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest()},"manifest":{"bytes":len(wire),"sha256":hashlib.sha256(wire).hexdigest()},"original_identities_before_after_equal":True,"complete_project_qualified":False,"elapsed_seconds":time.monotonic()-started}
write(out/"REPORT.json",(json.dumps(report,sort_keys=True,indent=2)+"\n").encode())
fd=os.open(out,os.O_RDONLY|os.O_DIRECTORY)
try:os.fsync(fd)
finally:os.close(fd)
print(json.dumps(report,sort_keys=True))
