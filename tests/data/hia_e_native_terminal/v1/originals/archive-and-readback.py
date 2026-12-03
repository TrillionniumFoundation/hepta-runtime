import gzip,hashlib,json,os,pathlib,stat,tarfile,time,sys
from pathlib import Path
out=Path("/home/qian-qi/HeptaRuntimeTasks/hia-E-first-business-originals-20261203-2c4ada-v2")
out.mkdir(mode=0o700,exist_ok=False)
(out/"observer-diagnosis.json").write_bytes(sys.stdin.buffer.read())
os.chmod(out/"observer-diagnosis.json",0o600)
roots={
 "original-job":Path("/home/qian-qi/HeptaRuntimeTasks/hia-common-D6-R6-installed-20261203-2c4ada/campaign-E-v1/acceptance/private/owner-state/jobs/1a23b593afa-3a0bde-1"),
 "original-component":Path("/home/qian-qi/HeptaRuntimeTasks/hia-E-candidate-service-component-execution-20261203-2c4ada-v1"),
 "diagnosis":out/"observer-diagnosis.json",
}
def digest(path):
 h=hashlib.sha256()
 with path.open("rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()
def walk(root):
 yield root
 if root.is_dir() and not root.is_symlink():
  for child in sorted(root.iterdir(),key=lambda p:p.name):
   yield from walk(child)
def snapshot():
 result={}
 for label,root in roots.items():
  for p in walk(root):
   s=p.lstat();name=label+("/"+str(p.relative_to(root)) if p!=root else "")
   row=dict(source=str(p),dev=s.st_dev,inode=s.st_ino,nlink=s.st_nlink,mode=stat.S_IMODE(s.st_mode),uid=s.st_uid,gid=s.st_gid,size=s.st_size,mtime_ns=s.st_mtime_ns,ctime_ns=s.st_ctime_ns)
   if stat.S_ISREG(s.st_mode):row.update(kind="file",sha256=digest(p))
   elif stat.S_ISDIR(s.st_mode):row.update(kind="directory")
   elif stat.S_ISLNK(s.st_mode):row.update(kind="symlink",target=os.readlink(p))
   else:raise ValueError("unarchivable special original path: "+str(p))
   current=p.lstat()
   def stable(q):return (q.st_dev,q.st_ino,q.st_nlink,q.st_mode,q.st_uid,q.st_gid,q.st_size,q.st_mtime_ns,q.st_ctime_ns)
   if stable(current)!=stable(s):raise ValueError("changed while hashing: "+str(p))
   result[name]=row
 return result
start=time.monotonic()
before=snapshot()
expected={
 "original-job/request.json":("70bfed28c587effd2425e112064277c1d3bd0a8c76a685c51fac87a906536ef8",3417),
 "original-job/stdin.bin":("06ecbd44886c27ca5216ed2d40ac2734cde3434ae317df2874fbc2e8470d5669",350),
 "original-job/exit.json":("f96be6314925de27c668827b95370245079d2f6304a97a427c8acc0a6c320f54",492),
 "original-job/exit.witness.json":("0053e6d75c266f3d6514fb65443a63ac7ca48ec6e6c5ecc50942fc540f9defda",199),
 "original-component/report.json":("3fd3a1b893a307bcc2ada72c617384f05d6bec8918c39430a4a4b289ef7d8bbe",1171197),
}
for name,(sha,size) in expected.items():
 assert before[name]["sha256"]==sha and before[name]["size"]==size,(name,"original identity")
index=json.dumps({"schema":"hia.component-original-index.v1","job_id":"1a23b593afa-3a0bde-1","parent_result":"HOLD","rows":before},sort_keys=True,indent=2).encode()+b"\n"
(out/"INDEX.json").write_bytes(index);os.chmod(out/"INDEX.json",0o600)
archive=out/"original-job-and-component.tar.gz"
with tarfile.open(archive,"x:gz",format=tarfile.PAX_FORMAT,dereference=False) as tf:
 for name,row in before.items():tf.add(row["source"],arcname=name,recursive=False)
os.chmod(archive,0o600)
seen={};hardlinks=0
with gzip.open(archive,"rb") as gf:
 with tarfile.open(fileobj=gf,mode="r|") as tf:
  for m in tf:
   assert m.name not in seen and m.name in before,("unexpected/repeated member",m.name)
   e=before[m.name];assert (m.mode,m.uid,m.gid)==(e["mode"],e["uid"],e["gid"]),("metadata",m.name)
   r={"kind":e["kind"],"mode":m.mode}
   if m.isfile():
    assert e["kind"]=="file" and m.size==e["size"]
    h=hashlib.sha256();total=0;f=tf.extractfile(m)
    for b in iter(lambda:f.read(1<<20),b""):h.update(b);total+=len(b)
    assert total==e["size"] and h.hexdigest()==e["sha256"],("file bytes",m.name)
    r.update(sha256=h.hexdigest(),size=total)
   elif m.islnk():
    assert e["kind"]=="file" and m.linkname in seen
    target=before[m.linkname]
    assert (target["dev"],target["inode"])==(e["dev"],e["inode"])
    assert seen[m.linkname].get("sha256")==e["sha256"] and seen[m.linkname].get("size")==e["size"]
    r.update(sha256=e["sha256"],size=e["size"],linkname=m.linkname);hardlinks+=1
   elif m.isdir():assert e["kind"]=="directory"
   elif m.issym():assert e["kind"]=="symlink" and m.linkname==e["target"];r["target"]=m.linkname
   else:raise ValueError("unexpected tar type")
   seen[m.name]=r
 while gf.read(1<<20):pass
assert set(seen)==set(before)
after=snapshot();assert before==after,"source changed during archive"
report={"schema":"hia.component-original-readback.v1","result":"PASS","scope":"original failed business job and component; no parent promotion","job_id":"1a23b593afa-3a0bde-1","original_worker_exit_code":4,"original_component_result":"HOLD","source_unchanged":True,"read_atime_excluded":True,"predecessor":{"job_id":"1a23b64fbcc-e37d-3fa1","result":"FAIL","reason":"reader compared atime changed by its own read; original bytes and output retained"},"gzip_full_eof_crc":True,"all_paths_modes_bytes_verified":True,"archive":{"path":str(archive),"bytes":archive.stat().st_size,"sha256":digest(archive)},"index":{"path":str(out/"INDEX.json"),"bytes":len(index),"sha256":hashlib.sha256(index).hexdigest()},"nodes":len(before),"regular_files":sum(v["kind"]=="file" for v in before.values()),"logical_file_bytes":sum(v["size"] for v in before.values() if v["kind"]=="file"),"hardlinks":hardlinks,"elapsed_seconds":time.monotonic()-start,"verified":seen}
raw=json.dumps(report,sort_keys=True,indent=2).encode()+b"\n";(out/"READBACK.json").write_bytes(raw);os.chmod(out/"READBACK.json",0o600)
print(json.dumps({k:v for k,v in report.items() if k!="verified"},sort_keys=True))
print(json.dumps({"readback_path":str(out/"READBACK.json"),"readback_bytes":len(raw),"readback_sha256":hashlib.sha256(raw).hexdigest()},sort_keys=True))
