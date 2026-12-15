import os,sys,stat,json,hashlib,resource,signal
from pathlib import Path
c=json.loads(sys.argv[1]);os.sched_setaffinity(0,{1})
resource.setrlimit(resource.RLIMIT_AS,(128*1024**2,)*2);resource.setrlimit(resource.RLIMIT_CPU,(10,10));signal.alarm(35)
def key(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
for name,x in sorted(c["archives"].items()):
 p=Path(x["path"])
 if p.parent!=Path("/home/qian-qi/wsp_global_root12_rog_20261215_5177_v1/stage_b_retention_v1") or p.name!=name:raise ValueError("bound original path")
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
 try:
  a=os.fstat(fd)
  if not stat.S_ISREG(a.st_mode) or a.st_nlink!=1 or a.st_size!=x["bytes"] or a.st_size>16*1024**2:raise ValueError("size/type")
  with os.fdopen(os.dup(fd),"rb") as f:b=f.read(a.st_size+1)
  if key(a)!=key(os.fstat(fd)) or key(a)!=key(p.lstat()) or len(b)!=x["bytes"] or hashlib.sha256(b).hexdigest()!=x["sha256"]:raise ValueError("whole identity")
  sys.stdout.buffer.write(len(b).to_bytes(8,"big"));sys.stdout.buffer.write(b);sys.stdout.buffer.flush()
 finally:os.close(fd)
signal.alarm(0)
