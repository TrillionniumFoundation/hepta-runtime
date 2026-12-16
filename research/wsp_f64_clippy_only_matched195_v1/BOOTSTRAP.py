# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Create-only sealed owner bootstrap. No retry, tests or native calls."""
import hashlib,json,os,sys
from pathlib import Path
ROOT=Path("/home/qq/wsp_f64_clippy_only_20261215_5177_v1")
raw=sys.stdin.buffer.read(65537)
if len(raw)>65536:raise RuntimeError("SOURCE_STDIN_CAP")
obj=json.loads(raw)
source=obj["source"].encode("utf-8")
if set(obj)!={"source"} or len(source)!=14192 or hashlib.sha256(source).hexdigest()!="52e1037ad7783ab764aa582968b1e0af752d893510a5bdc5af1c26f2a2009a8f":
 raise RuntimeError("SEALED_SOURCE")
if ROOT.parent.resolve()!=ROOT.parent or ROOT.exists() or ROOT.is_symlink():
 raise RuntimeError("CREATE_ONLY_TASK_ROOT")
os.umask(0o077)
ROOT.mkdir(mode=0o700)
p=ROOT/"clippy_only.py"
fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
try:
 view=memoryview(source)
 while view:
  n=os.write(fd,view)
  if n<=0:raise OSError("SOURCE_WRITE")
  view=view[n:]
 os.fsync(fd)
finally:os.close(fd)
fd=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY)
try:os.fsync(fd)
finally:os.close(fd)
sys.argv=[str(p)]
try:exec(compile(source,str(p),"exec"),{"__name__":"__main__","__file__":str(p)})
except SystemExit:raise
except BaseException as exc:
 failure={"schema":"wsp-f64-clippy-bootstrap-failure.v1","type":type(exc).__name__,"message":str(exc)[:3000],"tests_executed":0,"native_calls":0}
 r=(json.dumps(failure,sort_keys=True,separators=(",",":"))+"\n").encode()
 f=ROOT/"BOOTSTRAP_FAILURE.json"
 fd=os.open(f,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 try:
  view=memoryview(r)
  while view:
   n=os.write(fd,view)
   if n<=0:raise OSError("FAILURE_WRITE")
   view=view[n:]
  os.fsync(fd)
 finally:os.close(fd)
 print(r.decode(),end="")
 raise
