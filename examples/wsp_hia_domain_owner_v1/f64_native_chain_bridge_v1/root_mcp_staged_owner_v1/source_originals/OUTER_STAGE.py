# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Validate the complete frozen control carrier, then create one isolated task."""
import hashlib,json,os,stat,sys
from pathlib import Path
ROOT=Path("/home/qq/wsp_f64_mcp_owner_20261215_5177_v1")
CARRIER={"bytes":181513,"sha256":"8bece01c425ecda28a8c59ca06445ae2c04d2b57fde21a53f3905920925f377d"}
EXPECTED={"control_common.py":{"bytes":15829,"sha256":"7615122b0ab64db740a1c63617c368494742246e48afa1c84607dfb8c20114ab"},"stage_source.py":{"bytes":17512,"sha256":"2c239d25e9e4717b95c514f901f1a50030f31abe1c867f80adb3cabaa2aa76c0"},"qualify_clean.py":{"bytes":16485,"sha256":"b09e1d8caa027942db8218b539026227f8f89d247dd38cbda8d68eb941bc91c9"},"CONFIG.json":{"bytes":117491,"sha256":"bb12b7e71dc2ba1ab22e968d12ad5b251764a11faec3f5651c28373cd4528271"},"CONTROL_SEAL.json":{"bytes":487,"sha256":"170a6089d45b8c09dfc75c7770b0052633a83cf2b8e0cc40f2210dd128c16490"}}
PYTHON={"path":"/usr/bin/python3.14","bytes":7477160,"sha256":"52e0a13e60a981d8c4b6478be2ba5176f69da07948a056bf49cf6f077e30cb41"}
def need(value,reason):
    if not value:raise ValueError(reason)
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def unique(pairs):
    result={}
    for key,value in pairs:
        need(key not in result,"DUPLICATE_JSON")
        result[key]=value
    return result
def sync(path):
    descriptor=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(descriptor)
    finally:os.close(descriptor)
def write(path,raw):
    descriptor=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        view=memoryview(raw)
        while view:
            count=os.write(descriptor,view);need(count>0,"WRITE");view=view[count:]
        os.fsync(descriptor)
    finally:os.close(descriptor)
    need(path.read_bytes()==raw,"CONTROL_READBACK")
def main():
    raw=sys.stdin.buffer.read(1048577)
    need(pin(raw)==CARRIER and len(raw)<=1048576,"EXACT_CARRIER")
    value=json.loads(raw,object_pairs_hook=unique)
    need(value["schema"]=="wsp-f64-mcp-stage-carrier.v1" and set(value["files"])==set(EXPECTED),"EXACT_CARRIER_SET")
    payload={}
    for name,wanted in EXPECTED.items():
        row=value["files"][name];data=row["content"].encode()
        need({key:row[key]for key in("bytes","sha256")}==wanted and pin(data)==wanted,"WHOLE_SOURCE_PIN")
        payload[name]=data
    need(sys.flags.isolated and sys.dont_write_bytecode and sys.version_info[:3]==(3,14,4) and
         os.geteuid()==1000 and Path(sys.executable).resolve()==Path(PYTHON["path"]),"FIXED_AI395_PYTHON")
    need(pin(Path(PYTHON["path"]).read_bytes())=={key:PYTHON[key]for key in("bytes","sha256")},"PYTHON_IMAGE")
    need(ROOT.parent.resolve(strict=True)==ROOT.parent and not ROOT.exists() and not ROOT.is_symlink(),"CREATE_ONLY_ROOT")
    os.umask(0o077);os.mkdir(ROOT,0o700);sync(ROOT.parent)
    here=ROOT/"controls";os.mkdir(here,0o700);sync(ROOT)
    try:
        for name,data in payload.items():write(here/name,data)
        sync(here)
        write(ROOT/"BOOTSTRAP_RESULT.json",(json.dumps({"schema":"wsp-f64-mcp-bootstrap.v1",
            "status":"EXACT_CONTROLS_STAGED_NOT_COMPILED","carrier":CARRIER,"files":EXPECTED,
            "Rust":0,"native":0,"models":0},sort_keys=True,separators=(",",":"))+"\n").encode())
        sync(ROOT)
    except BaseException as error:
        failure=(json.dumps({"schema":"wsp-f64-mcp-bootstrap-failure.v1",
            "type":type(error).__name__,"message":str(error)[:2000],
            "Rust":0,"native":0,"models":0},sort_keys=True,separators=(",",":"))+"\n").encode()
        write(ROOT/"BOOTSTRAP_FAILURE.json",failure);sync(ROOT);raise
    path=here/"stage_source.py"
    sys.argv=[str(path),EXPECTED["CONFIG.json"]["sha256"]]
    globals_dict={"__name__":"__main__","__file__":str(path)}
    exec(compile(payload["stage_source.py"],str(path),"exec"),globals_dict)
if __name__=="__main__":main()
