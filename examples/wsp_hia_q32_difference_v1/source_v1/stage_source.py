# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""One bounded create-only source stage; no compiler, fixtures or native imports."""
import hashlib
import json
import os
from pathlib import Path
import platform
import resource
import sys
def pin(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def sync(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def write(path,raw):
    with path.open("xb") as stream:
        if stream.write(raw)!=len(raw):
            raise OSError("short source write")
        stream.flush();os.fsync(stream.fileno())
    sync(path.parent)
    if path.read_bytes()!=raw:
        raise ValueError("source readback differs")
if len(sys.argv)!=2:
    raise ValueError("exact carrier SHA256 required")
resource.setrlimit(resource.RLIMIT_AS,(256<<20,)*2)
resource.setrlimit(resource.RLIMIT_CPU,(15,)*2)
resource.setrlimit(resource.RLIMIT_FSIZE,(2<<20,)*2)
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
raw=sys.stdin.buffer.read(1048577)
if len(raw)>1048576 or pin(raw)["sha256"]!=sys.argv[1]:
    raise ValueError("bounded exact carrier")
bundle=json.loads(raw)
if bundle["schema"]!="wsp-hia-q32-difference-source-carrier-v1":
    raise ValueError("carrier schema")
files=bundle["files"]
if not isinstance(files,dict) or not 16<=len(files)<=40:
    raise ValueError("bounded source set")
prepared={}
for name,item in files.items():
    parts=Path(name).parts
    if (not parts or Path(name).is_absolute() or any(x in ("",".","..") or x.startswith(".") for x in parts)
        or str(Path(name))!=name or set(item)!={"content","bytes","sha256"}):
        raise ValueError("safe canonical source role")
    value=item["content"].encode()
    if pin(value)!={"bytes":item["bytes"],"sha256":item["sha256"]}:
        raise ValueError("source identity")
    prepared[name]=value
seal=json.loads(prepared["SOURCE_SEAL.json"])
if seal["schema"]!="wsp-hia-q32-difference-source-seal-v1" or set(prepared)!=set(seal["files"])|{"SOURCE_SEAL.json"}:
    raise ValueError("closed source set")
for name,expected in seal["files"].items():
    if pin(prepared[name])!=expected:
        raise ValueError("source seal mismatch")
protocol=json.loads(prepared["PROTOCOL_FROZEN.json"]);rt=protocol["runtime"]
if (Path(sys.executable).resolve()!=Path(rt["python"]).resolve()
    or platform.python_version()!=rt["version"] or platform.machine()!="x86_64"
    or sys.byteorder!="little" or pin(Path(rt["python"]).read_bytes())!=rt["image"]):
    raise ValueError("fixed actual Python runtime")
if 0 not in os.sched_getaffinity(0):
    raise ValueError("CPU0 unavailable")
os.sched_setaffinity(0,{0});os.umask(0o077)
root=Path(protocol["task_root"])
if str(root)!="/home/qq/wsp_hia_q32_difference_20261215_5177_v1" or root.parent.resolve(strict=True)!=root.parent:
    raise ValueError("fixed private task root")
root.mkdir(mode=0o700,exist_ok=False);sync(root.parent)
source=root/"source_v1";source.mkdir(mode=0o700);sync(root)
for name,value in sorted(prepared.items()):
    path=source/name
    path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    write(path,value)
receipt={"schema":"wsp-hia-q32-difference-source-stage-v1","status":"STAGED_NOT_EXECUTED",
    "source_root":str(source),"source_seal":pin(prepared["SOURCE_SEAL.json"]),
    "protocol":pin(prepared["PROTOCOL_FROZEN.json"]),"carrier":pin(raw),
    "files":{k:pin(v) for k,v in sorted(prepared.items())},"compiler_imports":0,
    "fixture_constructions":0,"builds":0,"native_calls":0,"model_calls":0,"DP_calls":0,"no_retry":True}
encoded=(json.dumps(receipt,sort_keys=True,indent=2)+"\n").encode()
write(root/"SOURCE_READY.json",encoded)
print(json.dumps({"status":"STAGED_NOT_EXECUTED","source_root":str(source),
                  "receipt":pin(encoded)},sort_keys=True))
