# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Create-only source bytes; no compiler import, test construction, model or FFI."""
import hashlib,json,os,platform,resource,stat,sys
from pathlib import Path

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def sync(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def write(path,raw):
    with path.open("xb") as stream:
        if stream.write(raw)!=len(raw):
            raise OSError("short source write")
        stream.flush()
        os.fsync(stream.fileno())
    sync(path.parent)
    if path.read_bytes()!=raw:
        raise ValueError("source readback differs")

def main():
    if len(sys.argv)!=3:
        raise ValueError("carrier SHA and publication commit required")
    expected,publication=sys.argv[1:]
    if len(publication)!=40 or any(x not in "0123456789abcdef" for x in publication):
        raise ValueError("root-verified publication commit format required")
    resource.setrlimit(resource.RLIMIT_AS,(536870912,)*2)
    resource.setrlimit(resource.RLIMIT_CPU,(10,)*2)
    resource.setrlimit(resource.RLIMIT_FSIZE,(2097152,)*2)
    raw=sys.stdin.buffer.read(1048577)
    if len(raw)>1048576 or sha(raw)!=expected:
        raise ValueError("bounded source carrier differs")
    bundle=json.loads(raw)
    if bundle["schema"]!="wsp-domain-gate-source-carrier-v1":
        raise ValueError("closed source carrier schema required")
    files=bundle["files"]
    if not isinstance(files,dict) or not 10<=len(files)<=32:
        raise ValueError("closed source count differs")
    prepared={}
    for name,item in files.items():
        if ("/" in name or name in (".","..") or name.startswith(".")
                or set(item)!={"content","bytes","sha256"}):
            raise ValueError("closed flat source role required")
        value=item["content"].encode()
        if len(value)!=item["bytes"] or sha(value)!=item["sha256"]:
            raise ValueError("source identity differs")
        prepared[name]=value
    p=json.loads(prepared["PROTOCOL.json"])
    if sha(prepared["PROTOCOL.json"])!=bundle["protocol_sha256"]:
        raise ValueError("protocol identity differs")
    for name,pin in p["files"].items():
        if {"bytes":len(prepared[name]),"sha256":sha(prepared[name])}!=pin:
            raise ValueError("protocol source pin differs")
    if set(prepared)!=set(p["files"])|{"PROTOCOL.json"}:
        raise ValueError("exact source set differs")
    rt=p["runtime"]
    if (Path(sys.executable).resolve()!=Path(rt["python"]).resolve()
            or platform.python_version()!=rt["version"]
            or platform.machine()!="x86_64" or sys.byteorder!="little"):
        raise ValueError("fixed runtime differs")
    python=Path(rt["python"]).read_bytes()
    if {"bytes":len(python),"sha256":sha(python)}!=rt["python_image"]:
        raise ValueError("fixed Python ELF differs")
    if 0 not in os.sched_getaffinity(0):
        raise ValueError("fixed CPU0 unavailable")
    os.sched_setaffinity(0,{0})
    os.umask(0o077)
    compiler=Path(p["compiler"]["root"])
    if compiler.resolve(strict=True)!=compiler or not compiler.is_dir():
        raise ValueError("retained compiler namespace missing")
    support=Path(p["support"]["root"])
    for name,pin in p["support"]["files"].items():
        path=support/name
        st=path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_size!=pin["bytes"]:
            raise ValueError("retained support role missing")
        value=path.read_bytes()
        if {"bytes":len(value),"sha256":sha(value)}!=pin:
            raise ValueError("retained support identity differs")
    root=Path(p["task_root"])
    if root.parent.resolve(strict=True)!=root.parent:
        raise ValueError("existing stable task parent required")
    root.mkdir(mode=0o700,exist_ok=False)
    sync(root.parent)
    source=root/"source"
    source.mkdir(mode=0o700,exist_ok=False)
    sync(root)
    for name,value in prepared.items():
        write(source/name,value)
    result={"schema":"wsp-domain-gate-source-stage-v1","status":"STAGED_NOT_EXECUTED",
        "carrier_sha256":expected,"protocol_sha256":bundle["protocol_sha256"],
        "publication_commit":publication,"source_root":str(source),
        "files":{k:{"bytes":len(v),"sha256":sha(v)} for k,v in prepared.items()},
        "compiler_imports":0,"case_construction":0,"builds":0,"native_calls":0,
        "model_calls":0,"DP_calls":0,"no_retry":True}
    data=(json.dumps(result,sort_keys=True,indent=2)+"\n").encode()
    write(root/"SOURCE_READY.json",data)
    print(json.dumps({"status":"STAGED_NOT_EXECUTED",
        "receipt":{"bytes":len(data),"sha256":sha(data)},"source_root":str(source)},sort_keys=True))

if __name__=="__main__":
    main()
