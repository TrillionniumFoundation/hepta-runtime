# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Create-only exact source staging, then the one owned execution. Requires root GO."""
import hashlib,json,os,resource,stat,sys
from pathlib import Path
ROOT=Path("/home/qian-qi/wsp_axis1_accepted_native_transaction_20261215_5177_v1")
PYTHON="/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12"
PYTHON_SHA="869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"
def need(x,m):
    if not x:raise ValueError(m)
def h(x):return hashlib.sha256(x).hexdigest()
def unique(pairs):
    out={}
    for k,v in pairs:
        need(k not in out,"duplicate source carrier key");out[k]=v
    return out
def parse(raw):
    return json.loads(raw,object_pairs_hook=unique,
        parse_constant=lambda _:(_ for _ in ()).throw(ValueError("nonfinite JSON")))
def syncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
def main():
    need(len(sys.argv)==4,"exact carrier hash,bytes,publication arguments")
    expected,n,commit=sys.argv[1],int(sys.argv[2]),sys.argv[3]
    need(0<n<=1024*1024 and len(expected)==64 and
         len(commit)==40 and all(c in "0123456789abcdef" for c in expected+commit),"frozen source carrier identity")
    raw=sys.stdin.buffer.read(1024*1024+1)
    need(len(raw)==n and h(raw)==expected,"exact entire carrier bytes")
    package=parse(raw)
    need(package["schema"]=="axis1-native-acceptance-execution-source-carrier-v1"
         and package["root"]==str(ROOT) and set(package)=={"schema","root","files"},"fixed new namespace")
    files={}
    for row in package["files"]:
        name=row["path"]
        need(type(name) is str and name and "/" not in name and "\\" not in name
             and name not in (".","..") and name not in files,"fixed unique source basename")
        data=row["content"].encode()
        need(len(data)==row["bytes"]<=262144 and h(data)==row["sha256"],"every exact source identity")
        files[name]=data
    seal=parse(files["SOURCE_SEAL.json"])
    need(set(files)==set(seal["files"])|{"SOURCE_SEAL.json"} and len(files)<=40,"whole exact source closure")
    for name,pin in seal["files"].items():
        need(len(files[name])==pin["bytes"] and h(files[name])==pin["sha256"],"source seal exact")
    need(os.path.realpath(sys.executable)==PYTHON and list(sys.version_info[:3])==[3,12,16],"existing qualified Python")
    st=os.stat(PYTHON)
    need(stat.S_ISREG(st.st_mode) and st.st_size==21233840 and st.st_nlink==1
         and not Path(PYTHON).is_symlink() and h(Path(PYTHON).read_bytes())==PYTHON_SHA,"fixed interpreter ELF")
    os.sched_setaffinity(0,{0})
    need(sorted(os.sched_getaffinity(0))==[0],"CPU0 only")
    resource.setrlimit(resource.RLIMIT_AS,(512*1024*1024,512*1024*1024))
    resource.setrlimit(resource.RLIMIT_CPU,(35,35))
    resource.setrlimit(resource.RLIMIT_FSIZE,(32*1024*1024,32*1024*1024))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    need(os.path.realpath(ROOT.parent)==str(ROOT.parent),"stable existing task parent")
    # This create-only namespace is never removed. A partial/unknown owner is not replayed.
    ROOT.mkdir(mode=0o700,exist_ok=False);syncdir(ROOT.parent);syncdir(ROOT)
    source=ROOT/"source_v1"
    source.mkdir(mode=0o700,exist_ok=False);syncdir(ROOT)
    for name,data in files.items():
        fd=os.open(source/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb") as f:
            need(f.write(data)==len(data),"source short write");f.flush();os.fsync(f.fileno())
        need((source/name).read_bytes()==data,"exact source whole readback")
    syncdir(source)
    sys.path.insert(0,str(source))
    sys.argv=["run_owner","--publication-commit",commit]
    from run_owner import main as owned
    owned()
if __name__=="__main__":
    main()
