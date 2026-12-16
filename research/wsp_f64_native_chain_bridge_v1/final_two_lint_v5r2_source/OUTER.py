# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Root-authorized create-only isolated source/cache qualification; no provider/native/model."""
import hashlib,json,os,sys,stat,traceback
from pathlib import Path
ROOT=Path("/home/qq/wsp_f64_native_chain_bridge_20261215_5177_v5r2")
entered=False
def need(x,m):
 if not x:raise ValueError(m)
def pairs(v):
 d={}
 for k,x in v:
  need(k not in d,"DUPLICATE_KEY");d[k]=x
 return d
def sync(p):
 fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(fd)
 finally:os.close(fd)
def save(p,b):
 fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 try:
  v=memoryview(b)
  while v:
   n=os.write(fd,v);need(n>0,"WRITE");v=v[n:]
  os.fsync(fd)
 finally:os.close(fd)
 sync(p.parent)
 need(p.read_bytes()==b,"READBACK")
try:
 raw=sys.stdin.buffer.read(1048577)
 need(len(raw)==83045 and hashlib.sha256(raw).hexdigest()=="70e99cb398b9e4c4e68e34f701ada926c5dd6984e89af1d83f1c2379d4ac54e7","EXACT_CARRIER")
 c=json.loads(raw,object_pairs_hook=pairs)
 need(set(c)=={"schema","files"} and c["schema"]=="wsp-f64-final-two-lint-carrier.v1","SCHEMA")
 need(set(c["files"])=={"CONFIG.json","control_common.py","qualify_once.py"},"FILES")
 data={}
 for n,r in c["files"].items():
  b=r["content"].encode();need(len(b)==r["bytes"] and hashlib.sha256(b).hexdigest()==r["sha256"],"SOURCE_PIN");data[n]=b
 need(sys.version_info[:3]==(3,14,4) and sys.dont_write_bytecode and os.geteuid()==1000,"PYTHON_UID")
 exe=Path(sys.executable).resolve(strict=True)
 with exe.open("rb") as f:
  h=hashlib.sha256();count=0
  for b in iter(lambda:f.read(1048576),b""):count+=len(b);h.update(b)
 need(count==7477160 and h.hexdigest()=="52e0a13e60a981d8c4b6478be2ba5176f69da07948a056bf49cf6f077e30cb41","PYTHON_IMAGE")
 need(ROOT.parent.resolve(strict=True)==ROOT.parent and not os.path.lexists(ROOT),"NEW_ROOT_ONLY")
 os.umask(0o077);ROOT.mkdir(mode=0o700);sync(ROOT.parent)
 (ROOT/"controls").mkdir(mode=0o700);sync(ROOT)
 save(ROOT/"CARRIER.original.json",raw)
 for n,b in data.items():save(ROOT/"controls"/n,b)
 sys.argv=[str(ROOT/"controls/qualify_once.py"),"08af25463e5c684ae1ea1ca352e39483bcf13cb89542fe4137170cf4377936a7"]
 entered=True
 exec(compile(data["qualify_once.py"],sys.argv[0],"exec"),{"__name__":"__main__","__file__":sys.argv[0]})
except SystemExit:raise
except BaseException as exc:
 print(json.dumps({"status":"OUTER_OR_OWNER_FAILURE","owner_entered":entered,
  "type":type(exc).__name__,"message":str(exc)[:2000],"traceback":traceback.format_exc()[-8000:],
  "Rust_execution_possible":entered,"native":0,"model":0,"automatic_retry":False},sort_keys=True))
 raise SystemExit(1)
