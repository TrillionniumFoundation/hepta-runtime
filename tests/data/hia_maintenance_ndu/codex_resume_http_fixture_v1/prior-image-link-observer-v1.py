import hashlib,json,os,pathlib,stat
base=pathlib.Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1")
rows=[]
for name in ("debug/codex-exec","debug/deps/all-e85a334a32ab75e9"):
 p=base/"cargo-target"/name;s=p.lstat();row={"path":str(p),"mode":oct(s.st_mode),"nlink":s.st_nlink,"inode":s.st_ino,"dev":s.st_dev,"uid":s.st_uid,"bytes":s.st_size,"mtime_ns":s.st_mtime_ns,"ctime_ns":s.st_ctime_ns,"regular":stat.S_ISREG(s.st_mode),"symlink":stat.S_ISLNK(s.st_mode)}
 if stat.S_ISREG(s.st_mode):
  matches=[]
  for d in (base/"cargo-target/debug",base/"cargo-target/debug/deps"):
   for e in os.scandir(d):
    if e.inode()==s.st_ino:
     q=e.stat(follow_symlinks=False)
     if q.st_dev==s.st_dev and q.st_ino==s.st_ino:matches.append(str(d/e.name))
  row["same_inode_paths"]=matches
 rows.append(row)
print(json.dumps({"schema":"hepta.runtime.codex-prior-image-link-observation.v1","images":rows,"model_requests":0,"source_mutated":False},sort_keys=True))
