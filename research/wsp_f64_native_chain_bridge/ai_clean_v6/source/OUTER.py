# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Validate the complete frozen control carrier, then create one isolated task."""
import hashlib,json,os,stat,sys
from pathlib import Path
ROOT=Path("/home/qq/wsp_f64_native_chain_bridge_20261215_5177_ai_clean_v6")
CARRIER={"bytes":93680,"sha256":"36781aa0cbd6f653bf2b1d7d643617da55e23aebded11d58925978825442aa3c"}
EXPECTED={"control_common.py":{"bytes":15829,"sha256":"7615122b0ab64db740a1c63617c368494742246e48afa1c84607dfb8c20114ab"},"stage_source.py":{"bytes":13413,"sha256":"3d5f8e140e3ebecd63f5b4cf467f6020a37742ff1a646f0cf49d6782a0123783"},"qualify_clean.py":{"bytes":15530,"sha256":"4e0d4443ec19866111ec0f759d32fd2e60ddaf865ccbe2c1ed99ae2947ad7d6f"},"CONFIG.json":{"bytes":40764,"sha256":"3d4084cad6b5e0b09289186083bccb3a328d9be94d45c4f3c19ab41bcf1815a7"},"CONTROL_SEAL.json":{"bytes":611,"sha256":"8612da6b97d7f25ce45c829f9e94ad6aba91951a6530ded1f108a07038a60e73"}}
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
    need(value["schema"]=="wsp-f64-ai-clean-stage-carrier.v1" and set(value["files"])==set(EXPECTED),"EXACT_CARRIER_SET")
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
        write(ROOT/"BOOTSTRAP_RESULT.json",(json.dumps({"schema":"wsp-f64-ai-clean-bootstrap.v1",
            "status":"EXACT_CONTROLS_STAGED_NOT_COMPILED","carrier":CARRIER,"files":EXPECTED,
            "Rust":0,"native":0,"models":0},sort_keys=True,separators=(",",":"))+"\n").encode())
        sync(ROOT)
    except BaseException as error:
        failure=(json.dumps({"schema":"wsp-f64-ai-clean-bootstrap-failure.v1",
            "type":type(error).__name__,"message":str(error)[:2000],
            "Rust":0,"native":0,"models":0},sort_keys=True,separators=(",",":"))+"\n").encode()
        write(ROOT/"BOOTSTRAP_FAILURE.json",failure);sync(ROOT);raise
    path=here/"stage_source.py"
    sys.argv=[str(path),EXPECTED["CONFIG.json"]["sha256"]]
    globals_dict={"__name__":"__main__","__file__":str(path)}
    exec(compile(payload["stage_source.py"],str(path),"exec"),globals_dict)
if __name__=="__main__":main()
