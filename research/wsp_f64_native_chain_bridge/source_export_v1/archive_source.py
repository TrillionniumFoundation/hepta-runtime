# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Archive existing pinned source bytes once. No compiler, cache, model or network."""
import os,sys,json,hashlib,stat,signal,resource,time,shutil,zipfile
from pathlib import Path
ROOT=Path("/home/qq/wsp_f64_native_chain_source_export_20261215_5177_v1")
OLD=Path("/home/qq/wsp_f64_native_chain_bridge_20261215_5177_v4")
WORK=OLD/"workspace"
SNAP={"bytes":2093063,"sha256":"edb65b6dc4fd4adba66abb5d89ed5606fe7eaa0265913afd8dbb13bd5b5241c5"}
MAX_ARCHIVE=293601280
def need(x,c):
    if not x:raise ValueError(c)
def pin(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def canon(x):return(json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def unique(items):
    d={}
    for k,v in items:need(k not in d,"duplicate JSON");d[k]=v
    return d
def sig(s):return tuple(str(v)for v in(s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_uid,s.st_gid))
def read(p,cap,want=None):
    p=Path(p);need(p.resolve(strict=True)==p,"real source")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW);parts=[];n=0
    try:
        before=os.fstat(fd);need(stat.S_ISREG(before.st_mode)and before.st_size<=cap,"regular cap")
        while True:
            b=os.read(fd,65536)
            if not b:break
            n+=len(b);need(n<=cap,"read cap");parts.append(b)
        need(sig(before)==sig(os.fstat(fd)),"source changed")
    finally:os.close(fd)
    need(n==before.st_size and sig(before)==sig(os.lstat(p)),"path changed")
    b=b"".join(parts)
    if want is not None:need(pin(b)==want,"whole pin:"+str(p))
    return b,sig(before)
def hashfile(p,cap):
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW);h=hashlib.sha256();n=0
    try:
        before=os.fstat(fd);need(stat.S_ISREG(before.st_mode)and before.st_size<=cap,"archive cap")
        while True:
            b=os.read(fd,1048576)
            if not b:break
            n+=len(b);need(n<=cap,"archive cap");h.update(b)
        need(n==before.st_size and sig(before)==sig(os.fstat(fd)),"archive changed")
    finally:os.close(fd)
    need(sig(before)==sig(os.lstat(p)),"archive name changed")
    return {"bytes":n,"sha256":h.hexdigest()}
def sync(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def save(p,b):
    need(len(b)<=8388608,"receipt cap")
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        v=memoryview(b)
        while v:
            n=os.write(fd,v);need(n>0,"write");v=v[n:]
        os.fsync(fd)
    finally:os.close(fd)
    sync(p.parent);read(p,8388608,pin(b));return {"path":str(p),**pin(b)}
def scan():
    need(WORK.resolve(strict=True)==WORK,"real workspace")
    out={};count=0
    for p in WORK.rglob("*"):
        count+=1;need(count<=30000,"entry cap");s=os.lstat(p)
        need(not stat.S_ISLNK(s.st_mode),"no symlink")
        if stat.S_ISREG(s.st_mode):
            name=p.relative_to(WORK).as_posix()
            need(len(name.encode())<=1024 and "\\"not in name and
                 all(x not in("","..",".")for x in name.split("/")) and
                 s.st_size<=67108864 and not(s.st_mode&0o7000),"ordinary bounded member")
            out[name]=sig(s)
        else:need(stat.S_ISDIR(s.st_mode),"no special file")
    return out,count
def stop(*_):raise TimeoutError("source-export180")
def main():
    need(sys.flags.isolated and sys.dont_write_bytecode and sys.version_info[:3]==(3,14,4),"fixed Python")
    resource.setrlimit(resource.RLIMIT_CPU,(120,150));resource.setrlimit(resource.RLIMIT_AS,(536870912,536870912))
    resource.setrlimit(resource.RLIMIT_FSIZE,(335544320,335544320));resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    allowed=os.sched_getaffinity(0);need(bool(allowed),"allowed CPU");os.sched_setaffinity(0,{min(allowed)})
    for x in(signal.SIGALRM,signal.SIGTERM,signal.SIGINT,signal.SIGXCPU):signal.signal(x,stop)
    signal.alarm(180);need(ROOT.parent.resolve(strict=True)==ROOT.parent,"real parent")
    os.mkdir(ROOT,0o700);sync(ROOT.parent);began=time.monotonic()
    r={"schema":"wsp-f64-existing-source-export.v1","status":"FAILED_OR_PARTIAL","failure":None,
       "source_files":0,"source_bytes":0,"source_unchanged":False,"full_member_readback":False,
       "Rust":0,"tests":0,"native":0,"models":0,"network":0,"subprocesses":0,"source_mutations":0}
    archive_role=None
    try:
        read(Path(sys.executable).resolve(),16777216,{"bytes":7477160,"sha256":"52e0a13e60a981d8c4b6478be2ba5176f69da07948a056bf49cf6f077e30cb41"})
        need(shutil.disk_usage(ROOT).free>=1073741824,"disk admission1GiB")
        snapshot,_=read(OLD/"SOURCE_SNAPSHOT.json",4194304,SNAP)
        value=json.loads(snapshot,object_pairs_hook=unique);need(set(value)=={"files"},"snapshot schema")
        rows={}
        for x in value["files"]:
            need(set(x)=={"path","bytes","sha256"}and type(x["bytes"])is int and
                 0<=x["bytes"]<=67108864 and x["path"]not in rows,"unique snapshot rows")
            rows[x["path"]]=x
        need(len(rows)==11041 and sum(x["bytes"]for x in rows.values())==250185604,"source count")
        before,count=scan();need(set(before)==set(rows),"complete exact namespace")
        for name in rows:need(int(before[name][4])==rows[name]["bytes"],"source file size")
        metadata=save(ROOT/"SOURCE_METADATA.original.json",canon({"root":str(WORK),"snapshot":SNAP,
            "entries":count,"files":before,"readonly_historical_link_counts_recorded":True}))
        archive=ROOT/"SOURCE.original.zip"
        fd=os.open(archive,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb")as stream:
            with zipfile.ZipFile(stream,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=1,allowZip64=False)as z:
                for name in sorted(rows):
                    raw,observed=read(WORK/name,67108864,{k:rows[name][k]for k in("bytes","sha256")})
                    need(observed==before[name],"source changed since scan")
                    info=zipfile.ZipInfo("workspace/"+name,date_time=(1980,1,1,0,0,0))
                    info.compress_type=zipfile.ZIP_DEFLATED;info.create_system=3
                    info.external_attr=((stat.S_IFREG|(int(observed[2])&0o777))&0xffff)<<16
                    z.writestr(info,raw,compresslevel=1);need(stream.tell()<=MAX_ARCHIVE,"archive output cap")
                    r["source_files"]+=1;r["source_bytes"]+=len(raw)
                z.writestr("SOURCE_SNAPSHOT.original.json",snapshot)
            stream.flush();os.fsync(stream.fileno())
        sync(ROOT);archive_role={"path":str(archive),**hashfile(archive,MAX_ARCHIVE)}
        with zipfile.ZipFile(archive,"r")as z:
            need(z.namelist()==["workspace/"+x for x in sorted(rows)]+["SOURCE_SNAPSHOT.original.json"],"exact archive set")
            for name in sorted(rows):
                need(pin(z.read("workspace/"+name))=={k:rows[name][k]for k in("bytes","sha256")},"archive member SHA")
            need(z.read("SOURCE_SNAPSHOT.original.json")==snapshot,"snapshot original bytes")
        after,after_count=scan();need(after==before and after_count==count,"all source metadata unchanged")
        read(OLD/"SOURCE_SNAPSHOT.json",4194304,SNAP)
        need(hashfile(archive,MAX_ARCHIVE)=={k:archive_role[k]for k in("bytes","sha256")},"whole archive stable")
        r.update(status="EXACT_SOURCE_ARCHIVED_NO_BUILD",source_unchanged=True,full_member_readback=True,
            snapshot=SNAP,metadata=metadata,archive_members=11042,entries=count,
            original_source={"files":11041,"bytes":250185604})
    except BaseException as e:r["failure"]={"type":type(e).__name__,"message":str(e)[:3000]}
    finally:
        signal.alarm(0);signal.alarm(15)
        r.update(wall_seconds=time.monotonic()-began,archive=archive_role,
            limits={"cpu_soft":120,"cpu_hard":150,"AS":536870912,"work_wall":180,"receipt_wall":15,
                    "H":210,"file_size":335544320,"archive_max":MAX_ARCHIVE,"single_source_max":67108864},
            final_source_target={"files":11041,"bytes":250185556,
                "snapshot_sha256":"a4f56fe07c8cee3cbed2348eb7e5684648b7e330fbd6ce6e05198f98e6ff79d6",
                "needs_exact_two_previously_reviewed_lint_edits":True},
            source_bytes_only=True,old_cache_or_binary_claimed_present=False)
        rr=save(ROOT/"RESULTS.json",canon(r))
        cc=save(ROOT/"COMPLETE.json",canon({"RESULTS":rr,"status":r["status"],"archive":archive_role}))
        print(canon({"status":r["status"],"RESULTS":rr,"COMPLETE":cc}).decode(),end="");signal.alarm(0)
    return 0 if r["status"]=="EXACT_SOURCE_ARCHIVED_NO_BUILD" else 1
if __name__=="__main__":raise SystemExit(main())
