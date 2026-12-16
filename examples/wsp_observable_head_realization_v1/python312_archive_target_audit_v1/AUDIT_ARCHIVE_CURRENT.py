#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Read-only comparison of original runtime archive members and current target roles."""
import hashlib
import json
import os
import posixpath
import resource
import signal
import stat
import sys
import tarfile
import time
import traceback

TASK="/home/qian-qi/wsp_python312_archive_target_audit_20261215_5177_v1"
KEY="wsp-python312-archive-target-audit-20261215-5177-v1"
ARCHIVE="/home/qian-qi/wsp_python312_full_archive_transport_20261215_5177_v1.tar.gz"
ARCHIVE_N=31012386
ARCHIVE_SHA="cd332a11067f6b347839bc5f88a350b0bc00437a1e1db7629d66e03a7d4fba56"
BASE="/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1"
TARGET=BASE+"/python_install/python"
MIB=1<<20
MIN_FREE=640*MIB
MAX_MEMBERS=20000
MAX_TOTAL=512*MIB
MAX_FILE=32*MIB
ELF_N=21233840
ELF_SHA="869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"
PINS=[
 ("PROFILE","/home/qian-qi/wsp_global_root12_rog_20261215_5177_v1/stage_b_metadata_v2/PROFILE.json",875,"ded4946ec72dfdae121cbe6077d64b840a20f6b660b4844819a412a5f6b2b22f"),
 ("RECEIPT","/home/qian-qi/wsp_global_root12_rog_20261215_5177_v1/stage_b_metadata_v2/RECEIPT.json",1807,"73fb7005cfa3b27573198cf76097d39fe8ef67601df5171b66bfcc390afac128"),
 ("NUMPY_CORE",BASE+"/deps/numpy/_core/_multiarray_umath.cpython-312-x86_64-linux-gnu.so",10808937,"ba96467ae494babaf7c3458b09cc03c4200c2e10010860d80e452ffb8b01c8cd"),
 ("NUMPY_BLAS",BASE+"/deps/numpy.libs/libscipy_openblas64_-fdde5778.so",25034001,"ee2039cf13a45e1e89f04d0cea9585657d93ffaa425594e1935161013fdf4e12"),
 ("RESTORED_ELF",TARGET+"/bin/python3.12",ELF_N,ELF_SHA)]
SOURCE=globals().get("__sealed_source__",b"")
ROOT=TARGET_FD=ARCHIVE_FD=None
START=time.monotonic()
STATE={"schema":"wsp.python312.archive_current_target_readonly.v1","key":KEY,"task_root":TASK,
 "target_root":TARGET,"status":"STARTING","original_target_writes":0,"model_calls":0,
 "array_decodes":0,"DP":0,"native":0,"solver":0,"target_python":0,"child_processes":0,
 "network_requests":0,"hash_actual_bytes":0,"actual_hash_budget_bytes":512*MIB}
class RestoreError(RuntimeError): pass
def need(ok,msg):
    if not ok: raise RestoreError(msg)
def ident(s):
    return {"dev":str(s.st_dev),"ino":str(s.st_ino),"bytes":s.st_size,
      "mtime_ns":str(s.st_mtime_ns),"ctime_ns":str(s.st_ctime_ns),
      "mode":oct(stat.S_IMODE(s.st_mode)),"nlink":s.st_nlink,"uid":str(s.st_uid),"gid":str(s.st_gid)}
def stable(s):
    return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_mode,s.st_nlink)
def real_directory(path):
    need(path.startswith("/") and all(x not in (".","..") for x in path.split("/")),"bad absolute directory")
    fd=os.open("/",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        for part in filter(None,path.split("/")):
            nxt=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            os.close(fd);fd=nxt
        return fd
    except BaseException:
        os.close(fd);raise
def relative_directory(path):
    fd=os.dup(TARGET_FD)
    try:
        if path:
            for part in path.split("/"):
                nxt=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
                os.close(fd);fd=nxt
        return fd
    except BaseException:
        os.close(fd);raise
def hash_fd(fd,size=None,sha=None):
    before=os.fstat(fd)
    need(stat.S_ISREG(before.st_mode),"not regular")
    need(0<=before.st_size<=MAX_TOTAL,"hash size cap")
    if size is not None: need(before.st_size==size,"file size mismatch")
    os.lseek(fd,0,os.SEEK_SET);h=hashlib.sha256();n=0
    while True:
        b=os.read(fd,MIB)
        if not b: break
        n+=len(b);need(n<=before.st_size,"file grew");h.update(b)
    after=os.fstat(fd)
    need(stable(before)==stable(after) and n==before.st_size,"file changed during hash")
    if sha is not None: need(h.hexdigest()==sha,"file SHA mismatch")
    return {"bytes":n,"sha256":h.hexdigest(),"metadata":ident(after)}
def hash_path(path,size=None,sha=None):
    p,n=os.path.split(path);d=real_directory(p)
    try: fd=os.open(n,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=d)
    finally: os.close(d)
    try: out=hash_fd(fd,size,sha);out["path"]=path;return out
    finally: os.close(fd)
def raw_json(obj):
    return (json.dumps(obj,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def persist(name,raw):
    need(ROOT is not None and "/" not in name and len(raw)<=16*MIB,"receipt bounds")
    fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=ROOT)
    try:
        with os.fdopen(fd,"wb",closefd=False) as f:
            f.write(raw);f.flush();os.fsync(fd)
    finally: os.close(fd)
    os.fsync(ROOT)
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def write_json(name,obj): return persist(name,raw_json(obj))
def free_bytes():
    fs=os.fstatvfs(ROOT);return fs.f_bavail*fs.f_frsize
def no_target_move():
    fd=real_directory(TARGET)
    try:
        a,b=os.fstat(fd),os.fstat(TARGET_FD)
        need((a.st_dev,a.st_ino)==(b.st_dev,b.st_ino),"target namespace moved")
    finally: os.close(fd)
def limited(kind,soft,hard):
    old=resource.getrlimit(kind)
    need(old[1]==resource.RLIM_INFINITY or old[1]>=hard,"inherited hard limit")
    resource.setrlimit(kind,(soft,hard))
def deadline(sig,frame): raise TimeoutError("90 second original-member readonly audit deadline")
def name_of(item):
    name=item.name.rstrip("/")
    need(len(name)<=1024 and not any(ord(c)<32 for c in name),"archive name length/control")
    need(name=="python" or name.startswith("python/"),"archive outside python root")
    need(not name.startswith("/") and all(x not in ("",".","..") for x in name.split("/")),"archive traversal")
    return "" if name=="python" else name[7:]
def read_members():
    members={};total=0
    os.lseek(ARCHIVE_FD,0,os.SEEK_SET)
    with os.fdopen(os.dup(ARCHIVE_FD),"rb") as stream:
        with tarfile.open(fileobj=stream,mode="r|gz") as tar:
            for item in tar:
                rel=name_of(item)
                need(rel not in members and len(members)<MAX_MEMBERS,"duplicate/count cap")
                need(item.size>=0 and not (item.mode & 0o7000),"negative size or special mode")
                row={"path":rel,"archive_name":item.name,"archive_mode":oct(item.mode & 0o777)}
                if item.isdir():
                    need(item.size==0,"directory payload");row["kind"]="directory"
                elif item.isfile():
                    need(item.size<=MAX_FILE,"member file exceeds 32 MiB")
                    total+=item.size;need(total<=MAX_TOTAL,"expanded archive cap")
                    row.update(kind="file",bytes=item.size,publish_mode=0o700 if item.mode & 0o111 else 0o600)
                    src=tar.extractfile(item);need(src is not None,"missing member stream")
                    h=hashlib.sha256();n=0
                    with src:
                        while True:
                            b=src.read(MIB)
                            if not b: break
                            n+=len(b);need(n<=item.size,"member overrun");h.update(b)
                    need(n==item.size,"member truncated")
                    row["sha256"]=h.hexdigest()
                elif item.issym():
                    link=item.linkname
                    need(link and len(link)<=1024 and not link.startswith("/") and not any(ord(c)<32 for c in link),"unsafe symlink")
                    dest=posixpath.normpath(posixpath.join(posixpath.dirname(rel),link))
                    need(dest not in ("..",".") and not dest.startswith("../"),"symlink escapes root")
                    row.update(kind="symlink",linkname=link,resolved_target=dest)
                elif item.islnk():
                    target=item.linkname.rstrip("/")
                    need(target.startswith("python/") and len(target)<=1024 and all(x not in ("",".","..") for x in target.split("/")),"unsafe hardlink")
                    row.update(kind="hardlink",resolved_target=target[7:])
                else: raise RestoreError("unsupported archive member type")
                members[rel]=row
    if "" not in members: members[""]={"path":"","archive_name":"python","archive_mode":None,"kind":"directory","implicit":True}
    need(members[""]["kind"]=="directory","root must be directory")
    for rel in list(members):
        if not rel: continue
        parent=posixpath.dirname(rel)
        while parent:
            if parent not in members:
                need(len(members)<MAX_MEMBERS,"implicit directory count cap")
                members[parent]={"path":parent,"archive_name":"python/"+parent,"archive_mode":None,"kind":"directory","implicit":True}
            need(members[parent]["kind"]=="directory","member through non-directory")
            parent=posixpath.dirname(parent)
    for rel,row in members.items():
        if row["kind"]=="symlink":
            seen={rel};dest=row["resolved_target"]
            while True:
                need(dest in members and dest not in seen,"dangling/cyclic archive symlink")
                seen.add(dest);target=members[dest]
                if target["kind"]!="symlink": break
                dest=target["resolved_target"]
        if row["kind"]=="hardlink":
            dest=row["resolved_target"];seen={rel}
            while True:
                need(dest in members and dest not in seen,"hardlink target missing/cyclic")
                seen.add(dest);target=members[dest]
                if target["kind"]=="hardlink": dest=target["resolved_target"];continue
                if target["kind"]=="file" and "copy_from" in target: dest=target["copy_from"];continue
                break
            need(members[dest]["kind"]=="file","hardlink target not regular")
            row.update(kind="file",hardlink_original_target=row["resolved_target"],copy_from=dest,
                       bytes=members[dest]["bytes"],sha256=members[dest]["sha256"],publish_mode=members[dest]["publish_mode"])
    need(members.get("bin/python3.12",{}).get("sha256")==ELF_SHA and members["bin/python3.12"]["bytes"]==ELF_N,"archive ELF identity")
    return members,total

def kind(st):
    if stat.S_ISREG(st.st_mode): return "file"
    if stat.S_ISDIR(st.st_mode): return "directory"
    if stat.S_ISLNK(st.st_mode): return "symlink"
    return "other"
def locate_parent(rel):
    fd=os.dup(TARGET_FD);parts=posixpath.dirname(rel).split("/") if "/" in rel else [];walk=[]
    try:
        for part in parts:
            walk.append(part);prefix="/".join(walk)
            try: before=os.stat(part,dir_fd=fd,follow_symlinks=False)
            except FileNotFoundError:
                os.close(fd);return None,{"status":"PARENT_MISSING","path":prefix}
            if not stat.S_ISDIR(before.st_mode):
                info={"status":"ANCESTOR_TYPE_MISMATCH","path":prefix,"kind":kind(before),"metadata":ident(before)}
                if stat.S_ISLNK(before.st_mode):info["link_target"]=os.readlink(part,dir_fd=fd)
                os.close(fd);return None,info
            nxt=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            after=os.fstat(nxt)
            if (before.st_dev,before.st_ino)!=(after.st_dev,after.st_ino):
                os.close(nxt);raise RestoreError("ancestor changed during open")
            os.close(fd);fd=nxt
        return fd,None
    except BaseException:
        os.close(fd);raise
def current(rel,with_hash):
    if rel=="":return {"status":"PRESENT","kind":"directory","metadata":ident(os.fstat(TARGET_FD))}
    d,blocked=locate_parent(rel)
    if d is None:return blocked
    name=posixpath.basename(rel)
    try:
        try: before=os.stat(name,dir_fd=d,follow_symlinks=False)
        except FileNotFoundError:return {"status":"ABSENT"}
        out={"status":"PRESENT","kind":kind(before),"metadata":ident(before)}
        if out["kind"]=="symlink":
            out["link_target"]=os.readlink(name,dir_fd=d)
            need(stable(before)==stable(os.stat(name,dir_fd=d,follow_symlinks=False)),"symlink changed")
        elif out["kind"]=="file" and with_hash:
            if before.st_size>MAX_FILE or STATE["hash_actual_bytes"]+before.st_size>STATE["actual_hash_budget_bytes"]:
                out["hash_status"]="NOT_READ_BOUND"
            else:
                fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=d)
                try:
                    need((before.st_dev,before.st_ino)==(os.fstat(fd).st_dev,os.fstat(fd).st_ino),"file identity changed")
                    actual=hash_fd(fd)
                finally:os.close(fd)
                STATE["hash_actual_bytes"]+=actual["bytes"]
                out.update(bytes=actual["bytes"],sha256=actual["sha256"],metadata=actual["metadata"],hash_status="CAPTURED")
        return out
    finally:os.close(d)
def signature(record):
    return {k:v for k,v in record.items() if k not in ("bytes","sha256","hash_status")}
def classify(expected,actual):
    status=actual["status"]
    if status in ("ABSENT","PARENT_MISSING"):return "MISSING"
    if status!="PRESENT":return status
    if actual["kind"]!=expected["kind"]:return "TYPE_MISMATCH"
    if expected["kind"]=="file":
        if actual["metadata"]["bytes"]!=expected["bytes"]:return "SIZE_MISMATCH"
        if actual.get("hash_status")!="CAPTURED":return "HASH_NOT_CAPTURED"
        return "MATCH_FILE" if actual["sha256"]==expected["sha256"] else "SHA_MISMATCH"
    if expected["kind"]=="symlink":
        return "MATCH_SYMLINK" if actual["link_target"]==expected["linkname"] else "LINK_MISMATCH"
    return "MATCH_DIRECTORY"
def audit():
    global ROOT,TARGET_FD,ARCHIVE_FD
    need(sys.flags.isolated and sys.dont_write_bytecode and sys.version_info[:3]==(3,14,4),"require original system control3.14.4 -I -B")
    need(SOURCE and len(SOURCE)<MIB,"sealed source")
    os.umask(0o077)
    before_cpus=sorted(os.sched_getaffinity(0));need(0 in before_cpus,"CPU0 unavailable")
    os.sched_setaffinity(0,{0})
    limited(resource.RLIMIT_AS,512*MIB,512*MIB)
    limited(resource.RLIMIT_CPU,45,46)
    limited(resource.RLIMIT_FSIZE,32*MIB,32*MIB)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    signal.signal(signal.SIGALRM,deadline);signal.alarm(90)
    parent=real_directory(os.path.dirname(TASK))
    try:
        fs=os.fstatvfs(parent);need(fs.f_bavail*fs.f_frsize>=64*MIB,"64MiB evidence space")
        os.mkdir(os.path.basename(TASK),0o700,dir_fd=parent);os.fsync(parent)
        ROOT=os.open(os.path.basename(TASK),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent)
    finally:os.close(parent)
    STATE["source"]=persist("AUDIT_ARCHIVE_CURRENT.py",SOURCE)
    STATE["affinity_before"]=before_cpus
    STATE["control_interpreter"]={"path":sys.executable,"version":sys.version,"target_interpreter_executed":False}
    TARGET_FD=real_directory(TARGET)
    STATE["target_root_before"]=ident(os.fstat(TARGET_FD))
    STATE["protected_before"]={label:hash_path(path,n,sha) for label,path,n,sha in PINS}
    d=real_directory(os.path.dirname(ARCHIVE))
    try:ARCHIVE_FD=os.open(os.path.basename(ARCHIVE),os.O_RDONLY|os.O_NOFOLLOW,dir_fd=d)
    finally:os.close(d)
    STATE["archive_before"]=hash_fd(ARCHIVE_FD,ARCHIVE_N,ARCHIVE_SHA)
    write_json("STARTED.json",STATE)
    members,total=read_members()
    rows=[];counts={};incomplete=False
    for rel,row in sorted(members.items()):
        try:
            actual=current(rel,True);status=classify(row,actual)
            if actual.get("hash_status")=="NOT_READ_BOUND" or status in ("READ_ERROR","ANCESTOR_TYPE_MISMATCH"):incomplete=True
        except BaseException as exc:
            if isinstance(exc,(KeyboardInterrupt,SystemExit,TimeoutError)):raise
            actual={"status":"READ_ERROR","type":type(exc).__name__,"errno":getattr(exc,"errno",None)}
            status="READ_ERROR";incomplete=True
        counts[status]=counts.get(status,0)+1
        rows.append({"path":TARGET+("/"+rel if rel else ""),"relative":rel,"classification":status,
                     "expected":row,"current":actual})
    changed=[]
    for row in rows:
        try:
            after=current(row["relative"],False)
            if signature(after)!=signature(row["current"]):changed.append({"relative":row["relative"],"before":row["current"],"after":after})
        except BaseException as exc:
            if isinstance(exc,(KeyboardInterrupt,SystemExit,TimeoutError)):raise
            changed.append({"relative":row["relative"],"after_error":type(exc).__name__})
    if changed:incomplete=True
    no_target_move()
    STATE["archive_after"]=hash_fd(ARCHIVE_FD,ARCHIVE_N,ARCHIVE_SHA)
    need(STATE["archive_after"]==STATE["archive_before"],"original archive changed")
    STATE["protected_after"]={label:hash_path(path,n,sha) for label,path,n,sha in PINS}
    need(STATE["protected_after"]==STATE["protected_before"],"protected original files changed")
    STATE["target_root_after"]=ident(os.fstat(TARGET_FD))
    need(STATE["target_root_after"]==STATE["target_root_before"],"target root changed during readonly audit")
    differences=[r for r in rows if not r["classification"].startswith("MATCH_")]
    files={}
    files["ALL_MEMBERS.json"]=write_json("ALL_MEMBERS.json",{"archive_sha256":ARCHIVE_SHA,"expected_regular_payload_bytes":total,
      "rows":rows,"scope":"Exact original archive namespace; no directory scan of unrelated extra files."})
    files["DIFFERENCES.json"]=write_json("DIFFERENCES.json",{"counts":counts,"differences":differences,
      "changed_during_audit":changed,"original_target_writes":0})
    STATE["files"]=files;STATE["counts"]=counts
    STATE["expected_regular_payload_bytes"]=total;STATE["member_roles"]=len(rows)
    STATE["difference_count"]=len(differences);STATE["changed_during_audit_count"]=len(changed)
    STATE["first_32_differences"]=[{"relative":r["relative"],"classification":r["classification"],
        "expected_bytes":r["expected"].get("bytes"),"actual_bytes":r["current"].get("metadata",{}).get("bytes"),
        "expected_sha256":r["expected"].get("sha256"),"actual_sha256":r["current"].get("sha256")} for r in differences[:32]]
    STATE["elapsed_seconds"]=time.monotonic()-START
    STATE["status"]="COMPARISON_COMPLETE_WITH_DIFFERENCES" if differences else "COMPARISON_COMPLETE_IDENTICAL"
    if incomplete:STATE["status"]="COMPARISON_METADATA_COMPLETE_CONTENT_INCOMPLETE"
    result=write_json("RESULTS.json",STATE)
    complete={"schema":"wsp.python312.readonly_comparison.complete.v1","status":STATE["status"],
      "result":result,"files":files,"counts":counts,"original_target_writes":0,"all_scientific_calls":0}
    write_json("COMPLETE.json",complete);print(json.dumps(complete,sort_keys=True),flush=True)
    return 2 if incomplete else 0
code=1
try:code=audit()
except BaseException as exc:
    STATE["status"]="AUDIT_FAILED_OR_PARTIAL";STATE["elapsed_seconds"]=time.monotonic()-START
    STATE["error"]={"type":type(exc).__name__,"reason":str(exc) if isinstance(exc,RestoreError) else None,
                   "frames":[{"line":f.lineno,"function":f.name} for f in traceback.extract_tb(exc.__traceback__)[-10:]]}
    try:
        if ROOT is not None:write_json("FAILURE.json",STATE)
    except BaseException as err:STATE["failure_receipt_error"]=type(err).__name__
    print(json.dumps(STATE,sort_keys=True),flush=True)
finally:
    signal.alarm(0)
    for fd in (ARCHIVE_FD,TARGET_FD,ROOT):
        if fd is not None:
            try:os.close(fd)
            except OSError:pass
sys.exit(code)
