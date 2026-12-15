# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Exact stdlib source preflight before importing the task-owned owner module."""
import hashlib,json,os,runpy,stat,sys
from pathlib import Path
ROOT=Path("/home/qian-qi/wsp_hia_domain_owner_20261215_5177_v2")
SOURCE=ROOT/"source"
def read(path,limit):
    if path.is_symlink():
        raise ValueError("source symlink")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        before=os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size>limit or before.st_nlink!=1:
            raise ValueError("bounded regular source required")
        raw=stream.read(limit+1)
        after=os.fstat(stream.fileno())
    stamp=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
    if stamp(before)!=stamp(after) or stamp(before)!=stamp(path.stat()):
        raise ValueError("source changed during observation")
    return raw
def pin(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
if len(sys.argv)<4 or sys.argv[2] not in ("build","qualify"):
    raise ValueError("frozen protocol/action/publication arguments required")
expected=sys.argv[1]
raw=read(SOURCE/"PROTOCOL.json",262144)
if pin(raw)["sha256"]!=expected:
    raise ValueError("source protocol digest differs")
protocol=json.loads(raw)
if protocol["task_root"]!=str(ROOT):
    raise ValueError("fixed owner namespace differs")
for name,identity in protocol["files"].items():
    if "/" in name or name.startswith(".") or pin(read(SOURCE/name,1048576))!=identity:
        raise ValueError("frozen source differs")
sys.argv=[str(SOURCE/"run_owner.py"),sys.argv[2],
          "--protocol-sha256",expected,"--publication-commit",sys.argv[3]]+sys.argv[4:]
runpy.run_path(str(SOURCE/"run_owner.py"),run_name="__main__")
