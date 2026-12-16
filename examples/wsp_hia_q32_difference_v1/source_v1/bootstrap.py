# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Exact stdlib-only source check before importing the task owner."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import stat
import sys
SOURCE=Path("/home/qq/wsp_hia_q32_difference_20261215_5177_v1/source_v1")
def read(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        before=os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size>limit or before.st_nlink!=1:
            raise ValueError("bounded private regular source required")
        value=stream.read(limit+1);after=os.fstat(stream.fileno())
    stamp=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
    if stamp(before)!=stamp(after) or stamp(before)!=stamp(path.stat()) or len(value)>limit:
        raise ValueError("source identity changed during read")
    return value
def pin(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
if len(sys.argv) not in (4,5) or sys.argv[1] not in ("build","qualify"):
    raise ValueError("phase/exact-seal/exact-protocol/[new-build-binding] required")
seal_raw=read(SOURCE/"SOURCE_SEAL.json",65536)
if pin(seal_raw)["sha256"]!=sys.argv[2]:
    raise ValueError("root-reviewed source seal")
seal=json.loads(seal_raw)
if seal["schema"]!="wsp-hia-q32-difference-source-seal-v1":
    raise ValueError("source seal schema")
for name,expected in seal["files"].items():
    parts=Path(name).parts
    if not parts or any(x in ("",".","..") or x.startswith(".") for x in parts) or Path(name).is_absolute():
        raise ValueError("safe source role")
    if pin(read(SOURCE/name,1048576))!=expected:
        raise ValueError("sealed source differs: "+name)
if pin(read(SOURCE/"PROTOCOL_FROZEN.json",65536))["sha256"]!=sys.argv[3]:
    raise ValueError("root-reviewed protocol")
args=[str(SOURCE/"run_owner.py"),sys.argv[1],"--source-seal-sha256",sys.argv[2],
      "--protocol-sha256",sys.argv[3]]
if len(sys.argv)==5:
    args+=["--build-binding-sha256",sys.argv[4]]
sys.argv=args
runpy.run_path(str(SOURCE/"run_owner.py"),run_name="__main__")
