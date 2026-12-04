import hashlib,json,os,pathlib,stat,sys
os.umask(0o077)
p=pathlib.Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1")
out=p/"stage7d-complete-gate-evidence-v1/text-transport-v2";out.mkdir(mode=0o700,exist_ok=False)
inputs=[
("complete-gate-REPORT.json",p/"stage7d-original-402-project-gate-v1/REPORT.json","6b02876d2cb9de8489360ff060307f04439486c6988671c18672e0d3f412ad1e"),
("INDEX.json",p/"stage7d-complete-gate-evidence-v1/INDEX.json","b8c07e702df875d9950cedf19b724cf22c3da082d2ef25f7d03ad3b91b74fd97"),
("ARCHIVE-REPORT.json",p/"stage7d-complete-gate-evidence-v1/REPORT.json","69319deb8fe908d8175b6f1cfea97b9f9f61ddefa189ad126c665248f52dd64a")]
rows=[]
for label,path,pin in inputs:
 s=path.lstat();assert stat.S_ISREG(s.st_mode) and s.st_nlink==1
 raw=path.read_bytes();assert hashlib.sha256(raw).hexdigest()==pin
 chunks=[]
 for i,off in enumerate(range(0,len(raw),45000)):
  b=raw[off:off+45000];b.decode("utf-8");f=out/(label+f".part{i:04d}");f.write_bytes(b)
  chunks.append({"path":str(f),"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"offset":off})
 t=path.lstat();assert (t.st_dev,t.st_ino,t.st_mode,t.st_nlink,t.st_uid,t.st_gid,t.st_size,t.st_mtime_ns,t.st_ctime_ns)==(s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
 assert hashlib.sha256(path.read_bytes()).hexdigest()==pin
 rows.append({"name":label,"path":str(path),"bytes":len(raw),"sha256":pin,"chunks":chunks})
r={"schema":"hepta.runtime.original-evidence-text-transport.v1","status":"PASS","source_changed":False,"new_tests":0,"files":rows}
raw=(json.dumps(r,sort_keys=True,indent=2)+"\n").encode();(out/"REPORT.json").write_bytes(raw)
print(json.dumps({"report":str(out/"REPORT.json"),"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"files":rows},sort_keys=True),flush=True)
