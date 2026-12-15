# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Create-only source staging; no package import, test, child or native call."""
import hashlib,json,os,resource,stat,sys
from pathlib import Path
ROOT=Path("/home/qian-qi/wsp_hia_real_history_20261215_5177_v1")
PYTHON="/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12"
PYTHON_SHA="869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"
def need(x,m):
    if not x:raise ValueError(m)
def sha(x):return hashlib.sha256(x).hexdigest()
def unique(pairs):
    out={}
    for k,v in pairs:need(k not in out,"duplicate carrier key");out[k]=v
    return out
def parse(raw):
    return json.loads(raw,object_pairs_hook=unique,parse_constant=lambda _:(_ for _ in ()).throw(ValueError("nonfinite carrier")))
def sync(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
def main():
    need(len(sys.argv)==3,"exact carrier SHA and bytes")
    expected=sys.argv[1];n=int(sys.argv[2])
    need(len(expected)==64 and all(c in "0123456789abcdef" for c in expected)
         and 0<n<=2*1024*1024,"bounded immutable carrier")
    raw=sys.stdin.buffer.read(2*1024*1024+1)
    need(len(raw)==n and sha(raw)==expected,"whole source carrier")
    package=parse(raw)
    need(package["schema"]=="wsp-real-history-source-carrier-v1"
         and package["root"]==str(ROOT) and set(package)=={"schema","root","files"},"fixed namespace")
    files={}
    for row in package["files"]:
        name=row["path"]
        need(type(name) is str and name and not name.startswith("/") and "\\" not in name
             and all(x not in ("",".","..") for x in name.split("/")) and name not in files,"unique safe source path")
        data=row["content"].encode()
        need(len(data)==row["bytes"]<=1024*1024 and sha(data)==row["sha256"],"exact source identity")
        files[name]=data
    need(len(files)<=64,"bounded whole source set")
    seal=parse(files["SOURCE_SEAL.json"])
    need(set(files)==set(seal["files"])|{"SOURCE_SEAL.json"},"complete source closure")
    for name,pin in seal["files"].items():
        need(len(files[name])==pin["bytes"] and sha(files[name])==pin["sha256"],"source seal")
    need(os.path.realpath(sys.executable)==PYTHON and sys.version_info[:3]==(3,12,16),"fixed Python")
    py=Path(PYTHON);st=py.stat()
    need(not py.is_symlink() and stat.S_ISREG(st.st_mode) and st.st_nlink==1
         and st.st_size==21233840 and sha(py.read_bytes())==PYTHON_SHA,"original interpreter ELF")
    os.umask(0o077);os.sched_setaffinity(0,{0})
    resource.setrlimit(resource.RLIMIT_AS,(256*1024*1024,256*1024*1024))
    resource.setrlimit(resource.RLIMIT_CPU,(10,10))
    resource.setrlimit(resource.RLIMIT_FSIZE,(2*1024*1024,2*1024*1024))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    need(os.path.realpath(ROOT.parent)==str(ROOT.parent),"existing real task parent")
    ROOT.mkdir(mode=0o700,exist_ok=False);sync(ROOT.parent);sync(ROOT)
    source=ROOT/"source_v1";source.mkdir(mode=0o700,exist_ok=False);sync(ROOT)
    for name,data in files.items():
        path=source/name;parent=source
        for part in Path(name).parts[:-1]:
            parent=parent/part
            if not parent.exists():parent.mkdir(mode=0o700,exist_ok=False);sync(parent.parent);sync(parent)
            need(parent.is_dir() and os.path.realpath(parent)==str(parent),"stable source parent")
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb") as f:
            need(f.write(data)==len(data),"source whole write");f.flush();os.fsync(f.fileno())
        need(path.read_bytes()==data,"whole source readback");sync(path.parent)
    sync(source)
    receipt={"status":"STAGED_SOURCE_ONLY","source_files":len(files),
       "source_bytes":sum(map(len,files.values())),"source_seal":{"bytes":len(files["SOURCE_SEAL.json"]),
       "sha256":sha(files["SOURCE_SEAL.json"])},"carrier":{"bytes":n,"sha256":expected},
       "H_inner_calls":0,"children":0,"tests":0,"native_model_DP_calls":0,"source_ref_moves":0}
    data=json.dumps(receipt,sort_keys=True,separators=(",",":")).encode()
    fd=os.open(ROOT/"STAGE_RECEIPT.json",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:f.write(data);f.flush();os.fsync(f.fileno())
    sync(ROOT);print(data.decode(),flush=True)
if __name__=="__main__":main()
