#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Acquire exactly one public pinned runtime archive; no target/runtime execution."""
import hashlib
import json
import os
import resource
import signal
import stat
import sys
import time
import traceback
import urllib.parse
import urllib.request

TASK = "/home/qian-qi/wsp_python312_full_archive_acquire_20261215_5177_v1"
KEY = "wsp-python312-full-archive-acquire-desktop-20261215-5177-v1"
IMAGE = "/home/qian-qi/.local/share/uv/python/cpython-3.13.12-linux-x86_64-gnu/bin/python3.13"
IMAGE_N = 29294624
IMAGE_SHA = "2f0d1c19c42c46668594cf96d6daab014349ddf9bce5f8bbcb153041805f5bfb"
ASSET = "cpython-3.12.16+20261211-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz"
URL = "https://github.com/astral-sh/python-build-standalone/releases/download/20261211/" + ASSET
SIZE = 31012386
SHA = "cd332a11067f6b347839bc5f88a350b0bc00437a1e1db7629d66e03a7d4fba56"
MIB = 1 << 20
SOURCE = globals().get("__sealed_source__", b"")
ROOT = None
START = time.monotonic()
STATE = {"schema":"wsp.python312.full_archive_acquire.v1","key":KEY,
         "status":"STARTING","task_root":TASK,"official_url":URL,
         "original_download_and_range_failures_preserved":True,
         "logical_download_attempts":0,"http_redirects":0,"received_bytes":0,
         "models":0,"array_decodes":0,"native_calls":0,"solvers":0,
         "child_processes":0,"runtime_installations":0,"target_publications":0}
class AcquireError(RuntimeError): pass
def need(v, why):
    if not v: raise AcquireError(why)
def meta(s):
    return {"dev":str(s.st_dev),"ino":str(s.st_ino),"bytes":s.st_size,
            "mtime_ns":str(s.st_mtime_ns),"ctime_ns":str(s.st_ctime_ns),
            "mode":oct(stat.S_IMODE(s.st_mode)),"nlink":s.st_nlink}
def stable(s):
    return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_mode)
def directory(path):
    need(path.startswith("/") and all(x not in (".","..") for x in path.split("/")),"bad directory")
    fd=os.open("/",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        for name in filter(None,path.split("/")):
            nxt=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            os.close(fd);fd=nxt
        return fd
    except BaseException:
        os.close(fd);raise
def regular(path):
    p,n=os.path.split(path);d=directory(p)
    try: fd=os.open(n,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=d)
    finally: os.close(d)
    try:
        need(stat.S_ISREG(os.fstat(fd).st_mode),"not regular")
        return fd
    except BaseException:
        os.close(fd);raise
def pin(path,size,sha):
    fd=regular(path)
    try:
        before=os.fstat(fd);need(before.st_size==size,"size mismatch")
        h=hashlib.sha256();n=0
        while True:
            b=os.read(fd,MIB)
            if not b: break
            n+=len(b);need(n<=size,"grew");h.update(b)
        after=os.fstat(fd)
        need(stable(before)==stable(after) and n==size and h.hexdigest()==sha,"pin/stability mismatch")
        return {"path":path,"bytes":n,"sha256":h.hexdigest(),"metadata":meta(after)}
    finally: os.close(fd)
def save(name,value):
    raw=value if isinstance(value,bytes) else (json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
    need(ROOT is not None and "/" not in name and len(raw)<=256*1024,"receipt bounds")
    fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=ROOT)
    try:
        with os.fdopen(fd,"wb",closefd=False) as f:
            f.write(raw);f.flush();os.fsync(fd)
    finally: os.close(fd)
    os.fsync(ROOT)
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def limit(kind,soft,hard):
    prior=resource.getrlimit(kind)
    need(prior[1]==resource.RLIM_INFINITY or prior[1]>=hard,"inherited hard limit")
    resource.setrlimit(kind,(soft,hard))
def timeout(signum,frame): raise TimeoutError("byte acquisition 360 second acceptance deadline")
class Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        parsed=urllib.parse.urlsplit(newurl)
        need(parsed.scheme=="https" and parsed.hostname in
             ("github.com","release-assets.githubusercontent.com","objects.githubusercontent.com"),
             "unexpected redirect origin")
        STATE["http_redirects"]+=1
        need(STATE["http_redirects"]<=5,"redirect limit")
        return super().redirect_request(req,fp,code,msg,headers,newurl)
def run():
    global ROOT
    need(sys.flags.isolated and sys.dont_write_bytecode,"require -I -B")
    need(sys.version_info[:3]==(3,13,12),"Desktop control version")
    need(os.path.realpath(sys.executable)==IMAGE,"Desktop control resolved path")
    need(SOURCE and len(SOURCE)<256*1024,"sealed source required")
    os.umask(0o077)
    cpus=sorted(os.sched_getaffinity(0));need(bool(cpus),"empty affinity")
    os.sched_setaffinity(0,{cpus[0]})
    limit(resource.RLIMIT_AS,512*MIB,512*MIB)
    limit(resource.RLIMIT_CPU,30,31)
    limit(resource.RLIMIT_FSIZE,32*MIB,32*MIB)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    signal.signal(signal.SIGALRM,timeout);signal.alarm(360)
    p=directory(os.path.dirname(TASK))
    try:
        fs=os.fstatvfs(p);need(fs.f_bavail*fs.f_frsize>=640*MIB,"free disk below 640 MiB")
        os.mkdir(os.path.basename(TASK),0o700,dir_fd=p);os.fsync(p)
        ROOT=os.open(os.path.basename(TASK),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=p)
    finally: os.close(p)
    STATE["interpreter"]=pin(IMAGE,IMAGE_N,IMAGE_SHA)
    STATE["affinity_before"]=cpus
    STATE["affinity_active"]=sorted(os.sched_getaffinity(0))
    STATE["source"]=save("ACQUIRE_OFFICIAL_ARCHIVE.py",SOURCE)
    save("STARTED.json",STATE)
    fd=os.open(ASSET,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=ROOT)
    try:
        opener=urllib.request.build_opener(Redirect())
        req=urllib.request.Request(URL,headers={"Accept-Encoding":"identity","User-Agent":"wsp-runtime-byte-custody/1.0"})
        STATE["logical_download_attempts"]=1
        with opener.open(req,timeout=60) as response:
            STATE["http_status"]=response.status
            need(response.status==200,"official full GET requires 200")
            need(response.headers.get("Content-Encoding","identity").lower()=="identity","content encoding")
            length=response.headers.get("Content-Length")
            if length is not None: need(length.isdigit() and int(length)==SIZE,"Content-Length mismatch")
            STATE["content_length_header"]=length
            STATE["final_host"]=urllib.parse.urlsplit(response.geturl()).hostname
            h=hashlib.sha256();count=0
            while True:
                block=response.read(min(MIB,SIZE-count+1))
                if not block: break
                count+=len(block);need(count<=SIZE,"archive overrun")
                h.update(block)
                view=memoryview(block)
                while view:
                    wrote=os.write(fd,view);need(wrote>0,"short write");view=view[wrote:]
                STATE["received_bytes"]=count
                os.fsync(fd)
            need(count==SIZE and h.hexdigest()==SHA,"archive whole pin mismatch")
            STATE["download_sha256"]=h.hexdigest()
        os.fsync(fd)
    finally: os.close(fd)
    os.fsync(ROOT)
    STATE["archive"]=pin(TASK+"/"+ASSET,SIZE,SHA)
    STATE["interpreter_after"]=pin(IMAGE,IMAGE_N,IMAGE_SHA)
    need(STATE["interpreter_after"]==STATE["interpreter"],"control image changed")
    fs=os.fstatvfs(ROOT);STATE["free_bytes_after"]=fs.f_bavail*fs.f_frsize
    STATE["status"]="EXACT_OFFICIAL_ARCHIVE_ACQUIRED"
    STATE["elapsed_seconds"]=time.monotonic()-START
    result=save("RESULTS.json",STATE)
    completion={"schema":"wsp.python312.full_archive_acquire.complete.v1","status":STATE["status"],
                "key":KEY,"result":result,"archive":STATE["archive"],"logical_download_attempts":1,
                "all_scientific_calls":0,"target_publications":0}
    save("COMPLETE.json",completion)
    print(json.dumps(completion,sort_keys=True),flush=True)
try:
    run();code=0
except BaseException as exc:
    STATE["status"]="FAILED_OR_PARTIAL_BYTE_ACQUISITION"
    STATE["elapsed_seconds"]=time.monotonic()-START
    STATE["failure"]={"type":type(exc).__name__,
                     "reason":str(exc) if isinstance(exc,AcquireError) else None,
                     "frames":[{"file":os.path.basename(f.filename),"line":f.lineno,"function":f.name}
                               for f in traceback.extract_tb(exc.__traceback__)[-10:]]}
    try:
        if ROOT is not None: save("FAILURE.json",STATE)
    except BaseException as err: STATE["failure_receipt_error_type"]=type(err).__name__
    print(json.dumps(STATE,sort_keys=True),flush=True);code=1
finally:
    signal.alarm(0)
    if ROOT is not None: os.close(ROOT)
sys.exit(code)
