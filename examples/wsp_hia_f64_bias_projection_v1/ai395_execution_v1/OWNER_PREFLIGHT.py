# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Read and pin every frozen source before importing the bounded owner."""
import hashlib,json,os,runpy,stat,sys
from pathlib import Path
ROOT=Path("/home/qq/wsp_hia_f64_bias_projection_20261215_5177_v1")
def read(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        before=os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or before.st_size>limit:
            raise ValueError("bounded original source required")
        raw=stream.read(limit+1);after=os.fstat(stream.fileno())
    fields=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    if len(raw)>limit or fields(before)!=fields(after) or fields(after)!=fields(path.stat(follow_symlinks=False)):
        raise ValueError("original source changed")
    return raw
def pin(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
if len(sys.argv)<5 or sys.argv[2] not in ("build","qualify"):
    raise ValueError("frozen action and binding arguments required")
if len(sys.argv)!=(5 if sys.argv[2]=="build" else 7):
    raise ValueError("exact phase arguments required")
protocol=read(ROOT/"control/CONTROL_PROTOCOL.json",1048576)
if pin(protocol)!={"bytes":7555,"sha256":"869e2d03a1859a377b48802bbdd1f30212b48c02cfadf32d69f55ab630b1360a"} or sys.argv[1]!="869e2d03a1859a377b48802bbdd1f30212b48c02cfadf32d69f55ab630b1360a":
    raise ValueError("exact control protocol differs")
p=json.loads(protocol)
if p["task_root"]!=str(ROOT):raise ValueError("fixed namespace")
for name,expected in p["staged_files"].items():
    if name.startswith("/") or any(part in ("",".","..") for part in name.split("/")):
        raise ValueError("source relative path")
    if pin(read(ROOT/name,1048576))!=expected:raise ValueError("frozen source differs: "+name)
owner=ROOT/"control/run_owner.py"
args=[str(owner),sys.argv[2],"--control-protocol-sha256",sys.argv[1],
      "--publication-commit",sys.argv[3],"--stage-result-sha256",sys.argv[4]]
if len(sys.argv)==7:
    args+=["--build-binding-sha256",sys.argv[5],"--build-owner-sha256",sys.argv[6]]
sys.argv=args
runpy.run_path(str(owner),run_name="__main__")
