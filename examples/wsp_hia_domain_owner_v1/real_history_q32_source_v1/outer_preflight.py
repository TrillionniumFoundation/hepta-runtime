# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Verify entire frozen source before importing the one-child owner."""
import hashlib,json,os,resource,runpy,stat,sys
from pathlib import Path
SOURCE=Path("/home/qian-qi/wsp_hia_real_history_20261215_5177_v1/source_v1")
def need(x,m):
    if not x:raise ValueError(m)
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def read(path,maximum):
    need(os.path.realpath(path)==str(path),"real source path")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as f:
        before=os.fstat(f.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_size<=maximum,"bounded regular source")
        raw=f.read(maximum+1);after=os.fstat(f.fileno())
    stamp=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
    need(stamp(before)==stamp(after)==stamp(path.stat()) and len(raw)==before.st_size,"whole stable source")
    return raw
def unique(pairs):
    d={}
    for k,v in pairs:need(k not in d,"duplicate source key");d[k]=v
    return d
def parse(raw):
    return json.loads(raw,object_pairs_hook=unique,parse_constant=lambda _:(_ for _ in ()).throw(ValueError("nonfinite source")))
need(len(sys.argv) in (4,5) and sys.argv[1] in ("qualify","consume"),"fixed phase/seal/source-manifest arguments")
phase,expected,manifest_blob=sys.argv[1:4]
need((phase=="qualify" and len(sys.argv)==4) or (phase=="consume" and len(sys.argv)==5),"GO only for consume")
seal_raw=read(SOURCE/"SOURCE_SEAL.json",1024*1024)
need(pin(seal_raw)["sha256"]==expected,"root-pinned whole source seal")
seal=parse(seal_raw)
for name,identity in seal["files"].items():
    need(type(name) is str and name and not name.startswith("/") and "\\" not in name
         and all(p not in ("",".","..") for p in name.split("/")),"source member")
    need(pin(read(SOURCE/name,1024*1024))==identity,"whole frozen source identity")
os.sched_setaffinity(0,{0});os.umask(0o077)
resource.setrlimit(resource.RLIMIT_AS,(1024*1024*1024,1024*1024*1024))
resource.setrlimit(resource.RLIMIT_CPU,((20,22) if phase=="qualify" else (80,85)))
resource.setrlimit(resource.RLIMIT_FSIZE,(32*1024*1024,32*1024*1024))
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
argv=[str(SOURCE/"run_owner.py"),"--phase",phase,"--source-seal-sha256",expected,"--source-manifest-blob",manifest_blob]
if phase=="consume":argv+=["--root-go-sha256",sys.argv[4]]
sys.argv=argv
runpy.run_path(str(SOURCE/"run_owner.py"),run_name="__main__")
