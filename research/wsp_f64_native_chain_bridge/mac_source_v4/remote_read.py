# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Read one already-verified archive over the existing SSH session. No writes."""
import os,sys,json,hashlib,stat,signal,resource,time
from pathlib import Path
ROOT=Path("/home/qq/wsp_f64_native_chain_source_export_20261215_5177_v1")
CAP=293601280
def need(x,c):
    if not x:raise ValueError(c)
def sig(s):return tuple(str(v)for v in(s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_uid,s.st_gid))
def unique(items):
    d={}
    for k,v in items:
        need(k not in d,"DUPLICATE_JSON");d[k]=v
    return d
def pin(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def read(p,limit,want):
    need(p.resolve(strict=True)==p,"REAL_FIXED_PATH")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW);parts=[];total=0
    try:
        before=os.fstat(fd);need(stat.S_ISREG(before.st_mode)and before.st_nlink==1 and before.st_size<=limit,"FIXED_REGULAR")
        while True:
            b=os.read(fd,65536)
            if not b:break
            total+=len(b);need(total<=limit,"READ_CAP");parts.append(b)
        need(sig(before)==sig(os.fstat(fd)),"FD_CHANGED")
    finally:os.close(fd)
    need(sig(before)==sig(os.lstat(p))and total==before.st_size,"PATH_CHANGED")
    raw=b"".join(parts);need(pin(raw)==want,"EXACT_PIN");return raw,sig(before)
def stopped(*_):raise TimeoutError("READONLY_EXPORT_WALL420")
def main():
    need(len(sys.argv)==7 and sys.flags.isolated and sys.dont_write_bytecode and sys.version_info[:3]==(3,14,4),"EXACT_READ_INTERFACE")
    sizes=[int(sys.argv[i])for i in(1,3,5)]
    shas=[sys.argv[i]for i in(2,4,6)]
    need(all(len(x)==64 and set(x)<=set("0123456789abcdef")for x in shas),"LOWER_HEX")
    need(0<sizes[0]<=CAP and 0<sizes[1]<=1048576 and 0<sizes[2]<=1048576,"ROLE_CAPS")
    archive_pin={"bytes":sizes[0],"sha256":shas[0]}
    result_pin={"bytes":sizes[1],"sha256":shas[1]}
    complete_pin={"bytes":sizes[2],"sha256":shas[2]}
    resource.setrlimit(resource.RLIMIT_CPU,(60,75))
    resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    allowed=os.sched_getaffinity(0);need(bool(allowed),"CPU");os.sched_setaffinity(0,{min(allowed)})
    for x in(signal.SIGALRM,signal.SIGTERM,signal.SIGINT,signal.SIGXCPU):signal.signal(x,stopped)
    signal.alarm(420)
    image=Path(sys.executable).resolve()
    # A readonly executable may have historical hardlinks; its full bytes remain fixed.
    fd=os.open(image,os.O_RDONLY|os.O_NOFOLLOW);h=hashlib.sha256();n=0
    try:
        before=os.fstat(fd);need(stat.S_ISREG(before.st_mode)and before.st_size==7477160,"PYTHON_SIZE")
        while True:
            b=os.read(fd,65536)
            if not b:break
            n+=len(b);h.update(b)
        need(sig(before)==sig(os.fstat(fd))and sig(before)==sig(os.lstat(image)),"PYTHON_STABLE")
    finally:os.close(fd)
    need(n==7477160 and h.hexdigest()=="52e0a13e60a981d8c4b6478be2ba5176f69da07948a056bf49cf6f077e30cb41","PYTHON_FULL_SHA")
    rr,rs=read(ROOT/"RESULTS.json",1048576,result_pin)
    cr,cs=read(ROOT/"COMPLETE.json",1048576,complete_pin)
    r=json.loads(rr,object_pairs_hook=unique);c=json.loads(cr,object_pairs_hook=unique)
    need(r["schema"]=="wsp-f64-existing-source-export.v1"and r["status"]=="EXACT_SOURCE_ARCHIVED_NO_BUILD"and
         r["failure"]is None and r["source_unchanged"]is True and r["full_member_readback"]is True and
         r["source_files"]==11041 and r["source_bytes"]==250185604 and r["archive_members"]==11042,"ORIGINAL_EXPORT_COMPLETE")
    p=ROOT/"SOURCE.original.zip";role={"path":str(p),**archive_pin}
    need(r["archive"]==role and c["archive"]==role and c["status"]==r["status"]and
         c["RESULTS"]=={"path":str(ROOT/"RESULTS.json"),**result_pin},"ORIGINAL_COMPLETE_CHAIN")
    need(p.resolve(strict=True)==p,"REAL_ARCHIVE_PATH")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        before=os.fstat(fd);need(stat.S_ISREG(before.st_mode)and before.st_nlink==1 and
             before.st_size==archive_pin["bytes"]and stat.S_IMODE(before.st_mode)==0o600,"ARCHIVE_ROLE")
        h=hashlib.sha256();n=0
        while True:
            b=os.read(fd,1048576)
            if not b:break
            n+=len(b);need(n<=archive_pin["bytes"],"BEFORE_ARCHIVE_CAP");h.update(b)
        need({"bytes":n,"sha256":h.hexdigest()}==archive_pin and sig(before)==sig(os.fstat(fd)),"BEFORE_ARCHIVE_SHA")
        os.lseek(fd,0,os.SEEK_SET);h=hashlib.sha256();n=0
        while True:
            b=os.read(fd,262144)
            if not b:break
            n+=len(b);need(n<=archive_pin["bytes"],"STREAM_CAP");h.update(b)
            v=memoryview(b)
            while v:
                q=os.write(1,v);need(q>0,"STREAM_WRITE");v=v[q:]
        need({"bytes":n,"sha256":h.hexdigest()}==archive_pin and sig(before)==sig(os.fstat(fd))and
             sig(before)==sig(os.lstat(p)),"AFTER_ARCHIVE_SHA")
    finally:os.close(fd)
    need(read(ROOT/"RESULTS.json",1048576,result_pin)[1]==rs and
         read(ROOT/"COMPLETE.json",1048576,complete_pin)[1]==cs,"ORIGINAL_RECEIPTS_UNCHANGED")
    signal.alarm(0)
if __name__=="__main__":
    try:main()
    except BaseException as exc:
        # Public source-archive facts only; no environment/configuration/credentials.
        message=json.dumps({"status":"READ_FAILED","type":type(exc).__name__,"message":str(exc)[:2000]},sort_keys=True)+"\n"
        os.write(2,message.encode());raise SystemExit(1)
