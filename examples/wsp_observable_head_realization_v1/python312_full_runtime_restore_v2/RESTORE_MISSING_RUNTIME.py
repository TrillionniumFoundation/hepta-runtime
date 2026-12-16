#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Restore only missing members of the exact original CPython archive; bytes only."""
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

TASK="/home/qian-qi/wsp_python312_full_runtime_restore_20261215_5177_v2"
KEY="wsp-python312-full-runtime-restore-20261215-5177-v2"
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
AUDIT_ROOT="/home/qian-qi/wsp_python312_archive_target_audit_20261215_5177_v1"
AUDIT_DIFFERENCES_SHA="fd8567fe0bd0d893a0f098d30a28751bfce9c25916d0741b694faecfd415085b"
AUDIT_RESULT_SHA="a732566a030b659ad377ea33ac603872b593f9dad4b6bd12094351e78d9da3f1"
PINS.extend([
 ("READONLY_AUDIT_DIFFERENCES",AUDIT_ROOT+"/DIFFERENCES.json",59824,AUDIT_DIFFERENCES_SHA),
 ("READONLY_AUDIT_RESULT",AUDIT_ROOT+"/RESULTS.json",18535,AUDIT_RESULT_SHA)])
HISTORICAL_CACHES=json.loads("{\"lib/python3.12/encodings/__pycache__/__init__.cpython-312.pyc\":{\"source_py\":\"lib/python3.12/encodings/__init__.py\",\"expected_release\":{\"archive_mode\":\"0o664\",\"archive_name\":\"python/lib/python3.12/encodings/__pycache__/__init__.cpython-312.pyc\",\"bytes\":5796,\"kind\":\"file\",\"path\":\"lib/python3.12/encodings/__pycache__/__init__.cpython-312.pyc\",\"publish_mode\":384,\"sha256\":\"d8bffb870488a0134f5a5f145c11d6a038404057abb6de94616bbf0e822905ce\"},\"observed\":{\"bytes\":5855,\"hash_status\":\"CAPTURED\",\"kind\":\"file\",\"metadata\":{\"bytes\":5855,\"ctime_ns\":\"1797234538191204014\",\"dev\":\"66306\",\"gid\":\"1000\",\"ino\":\"29162334\",\"mode\":\"0o600\",\"mtime_ns\":\"1797234538191204014\",\"nlink\":1,\"uid\":\"1000\"},\"sha256\":\"78daed17c774ae3925f51594e824c546e041e08f762c7668e41a3b0660d49253\",\"status\":\"PRESENT\"}},\"lib/python3.12/encodings/__pycache__/aliases.cpython-312.pyc\":{\"source_py\":\"lib/python3.12/encodings/aliases.py\",\"expected_release\":{\"archive_mode\":\"0o664\",\"archive_name\":\"python/lib/python3.12/encodings/__pycache__/aliases.cpython-312.pyc\",\"bytes\":12429,\"kind\":\"file\",\"path\":\"lib/python3.12/encodings/__pycache__/aliases.cpython-312.pyc\",\"publish_mode\":384,\"sha256\":\"5eafc969b3fa5c021ef7b4f2bdc2e89d1eb2fa12667335b4314e7f4a895c0684\"},\"observed\":{\"bytes\":12488,\"hash_status\":\"CAPTURED\",\"kind\":\"file\",\"metadata\":{\"bytes\":12488,\"ctime_ns\":\"1797234538192442182\",\"dev\":\"66306\",\"gid\":\"1000\",\"ino\":\"29162210\",\"mode\":\"0o600\",\"mtime_ns\":\"1797234538192442182\",\"nlink\":1,\"uid\":\"1000\"},\"sha256\":\"ce37c1429d01d61d5dd6f4d171d04581b0ec44a7dca5f36b0798d31c967bf8e5\",\"status\":\"PRESENT\"}},\"lib/python3.12/encodings/__pycache__/utf_8.cpython-312.pyc\":{\"source_py\":\"lib/python3.12/encodings/utf_8.py\",\"expected_release\":{\"archive_mode\":\"0o664\",\"archive_name\":\"python/lib/python3.12/encodings/__pycache__/utf_8.cpython-312.pyc\",\"bytes\":2168,\"kind\":\"file\",\"path\":\"lib/python3.12/encodings/__pycache__/utf_8.cpython-312.pyc\",\"publish_mode\":384,\"sha256\":\"31c51ab86a1dec6d4fd410cf8e357eacfd803a4d779b6fd4a368135938a87d58\"},\"observed\":{\"bytes\":2227,\"hash_status\":\"CAPTURED\",\"kind\":\"file\",\"metadata\":{\"bytes\":2227,\"ctime_ns\":\"1797234538192812976\",\"dev\":\"66306\",\"gid\":\"1000\",\"ino\":\"29162211\",\"mode\":\"0o600\",\"mtime_ns\":\"1797234538192812976\",\"nlink\":1,\"uid\":\"1000\"},\"sha256\":\"0b1012dec5c655a0c73d98571d8076c1cd40c63ac9b47e9acf1eaf78302ee720\",\"status\":\"PRESENT\"}}}")
AUDITED_MISSING=set()
SOURCE=globals().get("__sealed_source__",b"")
ROOT=TARGET_FD=ARCHIVE_FD=JOURNAL_FD=STAGE_FD=None
START=time.monotonic()
STATE={"schema":"wsp.python312.full_runtime_missing_restore.v2","key":KEY,"task_root":TASK,
 "target_root":TARGET,"status":"STARTING","archive":None,
 "target_publications_started":False,"publications_confirmed":0,"pending_publication":None,
 "network_requests":0,"child_processes":0,"target_python_executions":0,
 "model_calls":0,"array_decodes":0,"DP_calls":0,"native_calls":0,"solver_calls":0,
 "scientific_environment_revalidated":False,"preexisting_files_overwritten":0,
 "preexisting_permissions_changed":0,"preexisting_files_deleted":0}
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
def journal(phase,record):
    raw=(json.dumps({"phase":phase,**record},sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
    need(len(raw)<=8192,"journal record cap")
    view=memoryview(raw)
    while view:
        n=os.write(JOURNAL_FD,view);need(n>0,"journal short write");view=view[n:]
    os.fsync(JOURNAL_FD)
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
def deadline(sig,frame): raise TimeoutError("180 second missing-runtime byte restoration deadline")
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

def read_audit_original(label,name,size,sha):
    path=AUDIT_ROOT+"/"+name
    d=real_directory(AUDIT_ROOT)
    try: fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=d)
    finally: os.close(d)
    try:
        pin=hash_fd(fd,size,sha);pin["path"]=path
        need(pin==STATE["dependencies_before"][label],"audit evidence metadata changed")
        os.lseek(fd,0,os.SEEK_SET)
        with os.fdopen(os.dup(fd),"rb") as stream: raw=stream.read(size+1)
        need(len(raw)==size and hashlib.sha256(raw).hexdigest()==sha,"audit original readback")
        need(ident(os.fstat(fd))==pin["metadata"],"audit evidence changed during read")
    finally: os.close(fd)
    persist("AUDIT_"+name,raw)
    return json.loads(raw)
def bind_audited_exceptions(members):
    global AUDITED_MISSING
    data=read_audit_original("READONLY_AUDIT_DIFFERENCES","DIFFERENCES.json",59824,AUDIT_DIFFERENCES_SHA)
    result=read_audit_original("READONLY_AUDIT_RESULT","RESULTS.json",18535,AUDIT_RESULT_SHA)
    expected_counts={"MATCH_DIRECTORY":199,"MATCH_FILE":3508,"MATCH_SYMLINK":1049,"MISSING":74,"SIZE_MISMATCH":3}
    need(data["counts"]==result["counts"]==expected_counts,"audit counts changed")
    need(data["original_target_writes"]==0 and data["changed_during_audit"]==[],"audit not readonly/stable")
    need(result["status"]=="COMPARISON_COMPLETE_WITH_DIFFERENCES" and result["changed_during_audit_count"]==0,"audit not complete")
    need(result["member_roles"]==len(members)==4833,"archive role count changed")
    need(result["source"]["sha256"]=="085c33f310c0a0aaf2570857eaa73a488de794e8e66b5f7dc1148169f9256ce0","audit source identity")
    rows=data["differences"]
    need(len(rows)==77 and len({r["relative"] for r in rows})==77,"difference count/duplicates")
    missing=set();seen_caches=set()
    for row in rows:
        rel=row["relative"]
        need(row["path"]==TARGET+"/"+rel and rel in members and members[rel]==row["expected"],"audit/release role mismatch")
        if row["classification"]=="MISSING":
            need(row["expected"]["kind"]=="file" and row["current"]["status"]=="ABSENT","only audited absent regular files")
            missing.add(rel)
        else:
            need(row["classification"]=="SIZE_MISMATCH" and rel in HISTORICAL_CACHES,"unauthorized existing mismatch")
            entry=HISTORICAL_CACHES[rel]
            need(row["expected"]==entry["expected_release"] and row["current"]==entry["observed"],"historical cache pin changed")
            seen_caches.add(rel)
    need(len(missing)==74 and seen_caches==set(HISTORICAL_CACHES),"exact74/3 domain")
    AUDITED_MISSING=missing
    proof={}
    for rel,entry in HISTORICAL_CACHES.items():
        py=entry["source_py"]
        need(py in members and py not in HISTORICAL_CACHES and members[py]["kind"]=="file","explicit source.py missing")
        source=observe(py,members[py]);need(source["exists"],"source.py must already match original archive")
        old=observe(rel,members[rel]);need(old["exists"],"historical cache must remain present")
        proof[rel]={"current_cache":old,"source_py":py,"source_py_release":members[py],"source_py_current":source,
                    "original_archive_cache":entry["expected_release"]}
    STATE["historical_cache_before"]=proof
    STATE["historical_cache_scope"]="Exactly three byte-pinned historical pyc files retained; corresponding source.py matches original release. No semantic-equivalence claim for differing pyc bytes."
    STATE["audited_missing_paths"]=sorted(missing)

def observe(rel,row):
    if rel=="":
        st=os.fstat(TARGET_FD)
        need(stat.S_ISDIR(st.st_mode),"target root type")
        return {"exists":True,"kind":"directory","metadata":ident(st)}
    p,n=posixpath.split(rel)
    try: d=relative_directory(p)
    except FileNotFoundError: return {"exists":False}
    try:
        try: st=os.stat(n,dir_fd=d,follow_symlinks=False)
        except FileNotFoundError: return {"exists":False}
        kind=row["kind"]
        if kind=="directory":
            need(stat.S_ISDIR(st.st_mode),"existing target type mismatch: "+rel)
            return {"exists":True,"kind":kind,"metadata":ident(st)}
        if kind=="symlink":
            need(stat.S_ISLNK(st.st_mode),"existing symlink type mismatch: "+rel)
            link=os.readlink(n,dir_fd=d);after=os.stat(n,dir_fd=d,follow_symlinks=False)
            need(stable(st)==stable(after) and link==row["linkname"],"existing symlink mismatch: "+rel)
            return {"exists":True,"kind":kind,"linkname":link,"metadata":ident(after)}
        need(kind=="file" and stat.S_ISREG(st.st_mode),"existing file type mismatch: "+rel)
        fd=os.open(n,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=d)
        try:
            cache=HISTORICAL_CACHES.get(rel)
            expected=cache["observed"] if cache is not None else row
            out=hash_fd(fd,expected["bytes"],expected["sha256"])
            if cache is not None:
                need(out["metadata"]==cache["observed"]["metadata"],"historical cache metadata changed: "+rel)
            need((st.st_dev,st.st_ino)==(os.fstat(fd).st_dev,os.fstat(fd).st_ino),"target changed before open: "+rel)
        finally: os.close(fd)
        return {"exists":True,"kind":kind,**out}
    finally: os.close(d)
def preflight(members):
    for rel in sorted(members):
        row=members[rel];row["before"]=observe(rel,row)
    need(members[""]["before"]["exists"],"existing root required")
    missing=[r for r in members.values() if not r["before"]["exists"]]
    need({r["path"] for r in missing}==AUDITED_MISSING and len(missing)==74 and all(r["kind"]=="file" for r in missing),
         "missing set drifted from exact readonly audit")
    need(all(members[rel]["before"]["exists"] for rel in HISTORICAL_CACHES),"historical cache missing")
    unique_data={r.get("copy_from",r["path"]) for r in missing if r["kind"]=="file"}
    fs=os.fstatvfs(ROOT);unit=max(4096,fs.f_frsize)
    allocation=sum(((members[r]["bytes"]+unit-1)//unit)*unit for r in unique_data)
    required=MIN_FREE+allocation+32*MIB
    need(free_bytes()>=required,"insufficient free space for all missing bytes plus 640 MiB readiness reserve")
    STATE["preflight_summary"]={"members":len(members),"missing":len(missing),
      "missing_by_kind":{k:sum(r["kind"]==k for r in missing) for k in ("file","directory","symlink")},
      "missing_regular_bytes_logical":sum(r["bytes"] for r in missing if r["kind"]=="file"),
      "unique_staging_payload_bytes":sum(members[r]["bytes"] for r in unique_data),
      "allocation_upper_from_observed_frsize":allocation,
      "required_free_bytes":required,"free_bytes_observed":free_bytes()}
    STATE["preflight_manifest"]=write_json("PREFLIGHT_MANIFEST.json",{"schema":"wsp.runtime.original_member_comparison.v1",
      "archive_sha256":ARCHIVE_SHA,"members":[members[r] for r in sorted(members)],
      "extra_existing_files_not_enumerated_or_deleted":True})
    return missing,unique_data
def stage_missing(members,needed):
    global STAGE_FD
    os.mkdir("STAGED",0o700,dir_fd=ROOT);os.fsync(ROOT)
    STAGE_FD=os.open("STAGED",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=ROOT)
    stage_map={}
    os.lseek(ARCHIVE_FD,0,os.SEEK_SET)
    with os.fdopen(os.dup(ARCHIVE_FD),"rb") as stream:
        with tarfile.open(fileobj=stream,mode="r|gz") as tar:
            for item in tar:
                rel=name_of(item)
                if rel not in needed: continue
                row=members[rel]
                need(item.isfile() and item.size==row["bytes"] and rel not in stage_map,"staging member mismatch")
                name=("%05d"%len(stage_map))+".data"
                fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=STAGE_FD)
                src=tar.extractfile(item);need(src is not None,"staging stream missing")
                try:
                    h=hashlib.sha256();count=0
                    with src,os.fdopen(fd,"wb",closefd=False) as out:
                        while True:
                            b=src.read(MIB)
                            if not b: break
                            count+=len(b);need(count<=row["bytes"],"staging overrun")
                            h.update(b);out.write(b)
                        out.flush();os.fsync(fd)
                    need(count==row["bytes"] and h.hexdigest()==row["sha256"],"staged content mismatch")
                    os.fchmod(fd,row["publish_mode"]);os.fsync(fd)
                finally: os.close(fd)
                stage_map[rel]=name
    need(set(stage_map)==set(needed),"missing staged regular source")
    os.fsync(STAGE_FD)
    return stage_map
def verify_before_publication(members):
    no_target_move()
    for rel,row in members.items():
        need(observe(rel,row)==row["before"],"target changed since complete preflight: "+rel)
    for label,path,n,sha in PINS:
        need(hash_path(path,n,sha)==STATE["dependencies_before"][label],"protected dependency changed")
    need(hash_fd(ARCHIVE_FD,ARCHIVE_N,ARCHIVE_SHA)==STATE["archive"]["identity"],"archive changed before publication")
def publish_missing(missing,stage_map):
    rows=sorted(missing,key=lambda r:(0 if r["kind"]=="directory" else 1,r["path"].count("/"),r["path"]))
    for index,row in enumerate(rows):
        rel=row["path"];p,n=posixpath.split(rel);no_target_move()
        d=relative_directory(p)
        try:
            try: os.stat(n,dir_fd=d,follow_symlinks=False)
            except FileNotFoundError: pass
            else: raise RestoreError("missing target appeared before create-only publication: "+rel)
            pending={"ordinal":index,"path":rel,"kind":row["kind"],
                     "bytes":row.get("bytes"),"sha256":row.get("sha256"),
                     "linkname":row.get("linkname")}
            STATE["pending_publication"]=pending
            journal("INTENT",pending)
            STATE["target_publications_started"]=True
            if row["kind"]=="directory":
                os.mkdir(n,0o700,dir_fd=d)
            elif row["kind"]=="symlink":
                os.symlink(row["linkname"],n,dir_fd=d)
            else:
                staged=stage_map[row.get("copy_from",rel)]
                os.link(staged,n,src_dir_fd=STAGE_FD,dst_dir_fd=d,follow_symlinks=False)
            os.fsync(d)
            observed=observe(rel,row)
            need(observed["exists"],"created target absent")
            journal("CONFIRMED",{**pending,"observed":observed})
            STATE["publications_confirmed"]+=1
            STATE["pending_publication"]=None
        finally: os.close(d)
def verify_final(members):
    results=[]
    no_target_move()
    for rel,row in sorted(members.items()):
        after=observe(rel,row);need(after["exists"],"final member absent")
        before=row["before"]
        if before["exists"]:
            if row["kind"]=="directory":
                for key in ("dev","ino","mode","uid","gid"):
                    need(before["metadata"][key]==after["metadata"][key],"existing directory identity/mode changed: "+rel)
            else: need(before==after,"preexisting file/link changed: "+rel)
        results.append({"path":rel,"kind":row["kind"],"original_archive_mode":row["archive_mode"],
                        "expected_release_bytes":row.get("bytes"),"expected_release_sha256":row.get("sha256"),
                        "historical_cache_preserved":rel in HISTORICAL_CACHES,
                        "historical_cache_source_py":HISTORICAL_CACHES.get(rel,{}).get("source_py"),
                        "restored":not before["exists"],"after":after})
    return results
def run():
    global ROOT,TARGET_FD,ARCHIVE_FD,JOURNAL_FD
    need(sys.flags.isolated and sys.dont_write_bytecode,"require -I -B")
    need(sys.version_info[:3]==(3,14,4),"ROG byte-control interpreter version")
    need(SOURCE and len(SOURCE)<MIB,"sealed source")
    os.umask(0o077)
    available=sorted(os.sched_getaffinity(0));need(0 in available,"CPU 0 unavailable")
    os.sched_setaffinity(0,{0})
    limited(resource.RLIMIT_AS,512*MIB,512*MIB)
    limited(resource.RLIMIT_CPU,120,121)
    limited(resource.RLIMIT_FSIZE,32*MIB,32*MIB)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    signal.signal(signal.SIGALRM,deadline);signal.alarm(180)
    parent=real_directory(os.path.dirname(TASK))
    try:
        fs=os.fstatvfs(parent);need(fs.f_bavail*fs.f_frsize>=MIN_FREE,"initial free disk below 640 MiB")
        os.mkdir(os.path.basename(TASK),0o700,dir_fd=parent);os.fsync(parent)
        ROOT=os.open(os.path.basename(TASK),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent)
    finally: os.close(parent)
    STATE["source"]=persist("RESTORE_MISSING_RUNTIME.py",SOURCE)
    STATE["control_interpreter"]={"path":sys.executable,"version":sys.version,
                                 "resolved_path":os.path.realpath(sys.executable),
                                 "observed_image":hash_path(os.path.realpath(sys.executable)),
                                 "not_scientific_interpreter":True}
    STATE["affinity_before"]=available;STATE["affinity_active"]=sorted(os.sched_getaffinity(0))
    STATE["free_bytes_initial"]=free_bytes()
    TARGET_FD=real_directory(TARGET)
    need(os.fstat(TARGET_FD).st_uid==os.geteuid(),"target root owner")
    need(os.fstat(TARGET_FD).st_dev==os.fstat(ROOT).st_dev,"same filesystem required for atomic no-replace links")
    STATE["target_root_before"]=ident(os.fstat(TARGET_FD))
    STATE["dependencies_before"]={label:hash_path(path,n,sha) for label,path,n,sha in PINS}
    p,n=os.path.split(ARCHIVE);d=real_directory(p)
    try: ARCHIVE_FD=os.open(n,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=d)
    finally: os.close(d)
    STATE["archive"]={"path":ARCHIVE,"identity":hash_fd(ARCHIVE_FD,ARCHIVE_N,ARCHIVE_SHA)}
    save=write_json("STARTED.json",STATE)
    members,total=read_members()
    bind_audited_exceptions(members)
    STATE["archive_total_regular_payload_bytes"]=total
    missing,needed=preflight(members)
    staged=stage_missing(members,needed)
    STATE["staging_unique_files"]=len(staged)
    verify_before_publication(members)
    JOURNAL_FD=os.open("PUBLICATION_JOURNAL.jsonl",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=ROOT)
    os.fsync(ROOT)
    write_json("PRE_PUBLICATION.json",STATE)
    publish_missing(missing,staged)
    final=verify_final(members)
    STATE["dependencies_after"]={label:hash_path(path,n,sha) for label,path,n,sha in PINS}
    need(STATE["dependencies_after"]==STATE["dependencies_before"],"protected dependencies changed")
    STATE["archive_after"]=hash_fd(ARCHIVE_FD,ARCHIVE_N,ARCHIVE_SHA)
    need(STATE["archive_after"]==STATE["archive"]["identity"],"archive changed")
    STATE["final_manifest"]=write_json("FINAL_MEMBER_MANIFEST.json",{"schema":"wsp.runtime.final_original_members.v1",
      "archive_sha256":ARCHIVE_SHA,"all_non_cache_original_members_verified":True,
      "all_archive_members_byte_identical":False,"historical_cache_paths":sorted(HISTORICAL_CACHES),"members":final,
      "extra_preexisting_files_not_enumerated_or_removed":True,
      "preexisting_regular_files_and_symlinks_unchanged":True,
      "not_a_numerical_runtime_qualification":True})
    need(STATE["publications_confirmed"]==74 and STATE["pending_publication"] is None,"exact74 publication outcome")
    STATE["historical_cache_roles_preserved"]=3
    STATE["exact_original_non_cache_roles"]=len(members)-3
    STATE["all_archive_members_byte_identical"]=False
    STATE["free_bytes_after"]=free_bytes()
    STATE["readiness_free_at_least_640_mib"]=STATE["free_bytes_after"]>=MIN_FREE
    STATE["status"]="RESTORED_74_FILES_PRESERVED_3_HISTORICAL_CACHES" if STATE["readiness_free_at_least_640_mib"] else "RESTORED_74_FILES_3_CACHES_READINESS_BLOCKED_DISK"
    STATE["elapsed_seconds"]=time.monotonic()-START
    result=write_json("RESULTS.json",STATE)
    complete={"schema":"wsp.python312.full_runtime_missing_restore.complete.v2","key":KEY,"status":STATE["status"],
      "result":result,"archive_bytes":ARCHIVE_N,"archive_sha256":ARCHIVE_SHA,
      "member_roles_checked":len(members),"exact_original_non_cache_roles":len(members)-3,
      "historical_cache_roles_preserved":3,"all_archive_members_byte_identical":False,
      "new_publications_confirmed":STATE["publications_confirmed"],
      "pending_publication":STATE["pending_publication"],"all_scientific_calls":0,
      "target_python_executions":0,"scientific_environment_revalidated":False,
      "next_step":"Original fixed 20 qualification and actual numeric readiness remain required; no scientific source/profile/dependency is changed by this byte-only step."}
    write_json("COMPLETE.json",complete)
    print(json.dumps(complete,sort_keys=True),flush=True)
    return 0 if STATE["readiness_free_at_least_640_mib"] else 3
code=1
try: code=run()
except BaseException as exc:
    STATE["status"]="FAILED_OR_PARTIAL_RESTORATION"
    STATE["elapsed_seconds"]=time.monotonic()-START
    STATE["failure"]={"type":type(exc).__name__,"reason":str(exc) if isinstance(exc,RestoreError) else None,
      "frames":[{"file":os.path.basename(f.filename),"line":f.lineno,"function":f.name}
                for f in traceback.extract_tb(exc.__traceback__)[-12:]]}
    try:
        if ROOT is not None: write_json("FAILURE.json",STATE)
    except BaseException as err: STATE["failure_receipt_error_type"]=type(err).__name__
    print(json.dumps(STATE,sort_keys=True,allow_nan=False),flush=True)
finally:
    signal.alarm(0)
    errors=[]
    for label,fd in (("journal",JOURNAL_FD),("staged",STAGE_FD),("archive",ARCHIVE_FD),("target",TARGET_FD),("root",ROOT)):
        if fd is not None:
            try: os.close(fd)
            except OSError as err: errors.append({"descriptor":label,"type":type(err).__name__})
    if errors:
        print(json.dumps({"close_errors":errors}),flush=True);code=1
sys.exit(code)
