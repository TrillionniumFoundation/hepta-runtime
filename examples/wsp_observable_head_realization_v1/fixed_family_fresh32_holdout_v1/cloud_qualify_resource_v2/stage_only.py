# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Create-only three-file byte stage. Does not run plan, qualification, or provider."""
from pathlib import Path
import argparse, hashlib, json, os, resource, signal, stat, sys, time, traceback
ROOT=Path("/home/qian-qi/wsp_fresh32_colab_qualify_20261215_5177_v2")
TASK="wsp-fresh32-colab-qualification-20261215-5177-v2"
PYTHON="/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12"
PYTHON_PIN={"bytes":21233840,"sha256":"869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"}
ENTRY="/home/qian-qi/.local/bin/hepta-compute-wsp-private-folded-5177-v2"
ENTRY_PIN={"bytes":316,"sha256":"da13ea0ebbc68a40dab4ab1f8fe17567b92ff9821689363252d11f216be6c2b6"}
FILES={"SOURCE_CARRIER.json":{"bytes":147168,"sha256":"704e48b43f8a634e5256cb920ca081e55fdcfc9c5dae1e9a05ce32699f68b4aa"},"cloud_qualify.py":{"bytes":12554,"sha256":"5ec5d2211f54843f49bd4def05321d47f03f947eb32b40b1f45762ecc8dcd09c"},"PRIVATE_INPUT_MANIFEST.json":{"bytes":477,"sha256":"adec5c671b2e0d09b23968c9482e451f29f9f5c94e3f9e99c239ef877b323a40"}}
SOURCE_SEAL={"bytes":4291,"sha256":"924a11da410b183bed5f2469725df76e6740a4156ee9466165dda81e1c7c0085"}
PROTOCOL={"bytes":9382,"sha256":"1c6b12a9954d3e06741bde4f2825c1108a6a160ca0fde840dd1ece87b07a8da9"}
def need(ok,message):
    if not ok:raise ValueError(message)
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def encoded(o):return (json.dumps(o,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def parse(raw):
    def pairs(xs):
        d={}
        for k,v in xs:
            need(k not in d,"duplicate JSON key");d[k]=v
        return d
    def bad(_):raise ValueError("nonfinite JSON")
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=bad)
def syncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def read(path,pin,cap):
    p=Path(path);need(p.is_absolute(),"absolute source path")
    for x in [*reversed(p.parents),p]:need(not x.is_symlink(),"no symlink path")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        before=os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_size==pin["bytes"]<=cap,"bounded exact regular input")
        with os.fdopen(os.dup(fd),"rb") as f:raw=f.read(cap+1)
        token=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        need(token(before)==token(os.fstat(fd))==token(p.lstat()) and ident(raw)==pin,"stable whole bytes")
        return raw
    finally:os.close(fd)
def put(p,raw):
    with p.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    syncdir(p.parent)
    need(p.read_bytes()==raw,"staged byte readback")
def main():
    begin=time.monotonic();os.umask(0o077)
    a=argparse.ArgumentParser();a.add_argument("--carrier",required=True);a.add_argument("--bytes",type=int,required=True);a.add_argument("--sha256",required=True);args=a.parse_args()
    need(tuple(sys.version_info[:3])==(3,12,16) and Path(sys.executable).resolve()==Path(PYTHON).resolve(),"fixed byte-stage Python")
    read(PYTHON,PYTHON_PIN,32*1024**2);read(ENTRY,ENTRY_PIN,65536)
    need(0 in os.sched_getaffinity(0),"CPU0");os.sched_setaffinity(0,{0})
    resource.setrlimit(resource.RLIMIT_AS,(512*1024**2,)*2)
    resource.setrlimit(resource.RLIMIT_CPU,(20,21))
    def alarm(*_):raise TimeoutError("25-second byte stage")
    signal.signal(signal.SIGALRM,alarm);signal.alarm(25)
    raw=read(args.carrier,{"bytes":args.bytes,"sha256":args.sha256},1024**2)
    packet=parse(raw);need(packet["schema"]=="fresh-resource-v2-qualification-create-only-stage-v1" and packet["stage_root"]==str(ROOT) and packet["task_id"]==TASK,"exact byte-stage namespace")
    rows=packet["files"];need(len(rows)==3,"three exact target files")
    data={}
    for row in rows:
        name=row["path"];need(name in FILES and name not in data and set(row)=={"path","content","bytes","sha256"},"fixed source entry")
        b=row["content"].encode()
        need(ident(b)==FILES[name]=={k:row[k] for k in ("bytes","sha256")},"whole target identity")
        data[name]=b
    need(set(data)==set(FILES),"complete target closure")
    carrier=parse(data["SOURCE_CARRIER.json"]);sources=carrier["files"]
    need(carrier["schema"]=="fresh-holdout-source-only-carrier-v1" and len(sources)==31,"same31 source carrier")
    content={}
    for n,row in sources.items():
        need(Path(n).name==n and n not in (".",".."),"flat scientific source member")
        b=row["content"].encode();need(ident(b)==row["identity"],"source row exact");content[n]=b
    need(ident(content["SOURCE_SEAL.json"])==SOURCE_SEAL and ident(content["PROTOCOL_FROZEN.json"])==PROTOCOL,"resource-v2 exact seal/protocol")
    seal=parse(content["SOURCE_SEAL.json"])
    need(set(content)==set(seal["files"])|{"SOURCE_SEAL.json"},"exact sealed source set")
    for n,pin in seal["files"].items():need(ident(content[n])==pin,"all30 original sealed entries")
    manifest=parse(data["PRIVATE_INPUT_MANIFEST.json"])
    need(manifest["schema"]=="hepta-private-input-manifest-v1" and manifest["is_private"] is True and manifest["owning_task"]==TASK and manifest["license_name"]=="LicenseRef-Hepta-Private","formal existing private manifest")
    need(manifest["files"]==[{"name":"fresh-source.json","path":str(ROOT/"SOURCE_CARRIER.json"),**FILES["SOURCE_CARRIER.json"]}] and manifest["total_bytes"]==FILES["SOURCE_CARRIER.json"]["bytes"],"single fixed source carrier")
    for p in [*reversed(ROOT.parents),ROOT]:need(not p.is_symlink(),"no target symlink")
    ROOT.mkdir(mode=0o700,parents=False,exist_ok=False);syncdir(ROOT.parent);syncdir(ROOT)
    put(ROOT/"STAGE_STARTED.json",encoded({"carrier":ident(raw),"task_id":TASK,"maximum_stage_attempts":1,"provider_calls":0,"qualification_calls":0}))
    try:
        for n,b in sorted(data.items()):put(ROOT/n,b)
        need(time.monotonic()-begin<=25,"stage acceptance deadline")
        result={"status":"COMPLETE_THREE_FILE_BYTE_STAGE_NO_DISPATCH","task_id":TASK,
          "carrier":ident(raw),"files":FILES,"source_members_validated":31,"source_seal":SOURCE_SEAL,"protocol":PROTOCOL,
          "entry":ENTRY_PIN,"python":PYTHON_PIN,"affinity":[0],"elapsed_seconds":time.monotonic()-begin,
          "provider_calls":0,"plan_calls":0,"qualification_calls":0,"model_calls":0,"DP_calls":0,"seed_draws":0}
        put(ROOT/"STAGE_COMPLETE.json",encoded(result));print(json.dumps(result),flush=True)
    except BaseException as exc:
        put(ROOT/"STAGE_FAILURE.json",encoded({"status":"FAILED_BYTE_STAGE_NO_RETRY","error_type":type(exc).__name__,"message":str(exc),"traceback":traceback.format_exc(limit=12),"created_originals_retained":True,"provider_calls":0,"qualification_calls":0}))
        raise
    finally:signal.alarm(0)
if __name__=="__main__":main()
