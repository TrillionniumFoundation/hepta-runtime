#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Observe own fresh child and existing runtime identities; alter only child limits."""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import platform
import resource
import signal
import subprocess
import sys
import time


def stop(_signal, _frame):
    raise TimeoutError('20-second read-only platform probe')


signal.signal(signal.SIGALRM, stop)
signal.alarm(20)
START=time.monotonic()

CHILD=r'''
import ctypes,json,os,platform,resource,signal,sys,time
signal.alarm(12)
class TaskInfo(ctypes.Structure):
    _fields_=[(name,ctypes.c_uint64) for name in ['virtual','resident','user','system','threads_user','threads_system']]+[(name,ctypes.c_int32) for name in ['policy','faults','pageins','cow_faults','messages_sent','messages_received','syscalls_mach','syscalls_unix','csw','threadnum','numrunning','priority']]
class Rlimit(ctypes.Structure):
    _fields_=[('cur',ctypes.c_uint64),('max',ctypes.c_uint64)]
lib=ctypes.CDLL('/usr/lib/libproc.dylib',use_errno=True)
lib.proc_pidinfo.argtypes=[ctypes.c_int,ctypes.c_int,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_int]
lib.proc_pidinfo.restype=ctypes.c_int
libc=ctypes.CDLL(None,use_errno=True)
libc.setrlimit.argtypes=[ctypes.c_int,ctypes.POINTER(Rlimit)];libc.setrlimit.restype=ctypes.c_int
def vm():
    info=TaskInfo();ctypes.set_errno(0)
    n=lib.proc_pidinfo(os.getpid(),4,0,ctypes.byref(info),ctypes.sizeof(info))
    if n!=ctypes.sizeof(info):raise RuntimeError(('PROC_PIDTASKINFO extent',n,ctypes.get_errno()))
    return dict(virtual_bytes=info.virtual,resident_bytes=info.resident,threads=info.threadnum,returned_bytes=n)
before=vm();rows=[]
for name,allowed in [('RLIMIT_AS',768*1024*1024),('RLIMIT_CPU',25),('RLIMIT_NOFILE',64),('RLIMIT_CORE',0),('RLIMIT_FSIZE',1024*1024)]:
    kind=getattr(resource,name);old=resource.getrlimit(kind);cap=Rlimit(allowed,allowed)
    ctypes.set_errno(0);rc=libc.setrlimit(kind,ctypes.byref(cap));err=ctypes.get_errno()
    rows.append(dict(name=name,kind=kind,before=list(old),requested=[allowed,allowed],returncode=rc,errno=err,errno_message=os.strerror(err) if rc else None,after=list(resource.getrlimit(kind))))
print(json.dumps(dict(schema='hepta.darwin.original-limit-child.v1',pid=os.getpid(),parent_pid=os.getppid(),python=sys.executable,platform=platform.system(),release=platform.release(),machine=platform.machine(),vm_before=before,vm_after=vm(),rows=rows,scope='Fresh Python control only; individually attempt original five caps; no Runtime guard modification; no model input'),sort_keys=True),flush=True)
'''


def main():
    if sys.platform!='darwin':
        raise RuntimeError('Darwin-only actual observation')
    names=('RLIMIT_AS','RLIMIT_CPU','RLIMIT_NOFILE','RLIMIT_CORE','RLIMIT_FSIZE')
    before={name:list(resource.getrlimit(getattr(resource,name))) for name in names}
    usage=resource.getrusage(resource.RUSAGE_CHILDREN)
    proc=subprocess.run([sys.executable,'-B','-c',CHILD],stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=14,check=False)
    child=json.loads(proc.stdout) if proc.returncode==0 else None
    after={name:list(resource.getrlimit(getattr(resource,name))) for name in names}
    if before!=after:
        raise RuntimeError('parent limits changed unexpectedly')
    listing=subprocess.run(['/bin/ps','-axo','pid=,comm='],stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=3,check=False)
    candidates=[]
    for line in listing.stdout.decode().splitlines():
        fields=line.strip().split(None,1)
        if len(fields)==2 and 'hepta-runtime' in Path(fields[1]).name.lower():
            candidates.append(dict(pid=int(fields[0]),executable_path=fields[1]))
    if len(candidates)>16:
        raise RuntimeError('bounded runtime identity set exceeded')
    libproc=ctypes.CDLL('/usr/lib/libproc.dylib',use_errno=True)
    libproc.proc_pidpath.argtypes=[ctypes.c_int,ctypes.c_void_p,ctypes.c_uint32]
    libproc.proc_pidpath.restype=ctypes.c_int
    libproc.proc_pidinfo.argtypes=[ctypes.c_int,ctypes.c_int,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_int]
    libproc.proc_pidinfo.restype=ctypes.c_int
    identities={}
    for row in candidates:
        path_buffer=ctypes.create_string_buffer(4096)
        ctypes.set_errno(0)
        path_count=libproc.proc_pidpath(row['pid'],path_buffer,4096)
        row['proc_pidpath_return']=path_count
        row['proc_pidpath_errno']=ctypes.get_errno()
        if path_count>0:
            row['executable_path']=os.fsdecode(path_buffer.value)
        task_buffer=ctypes.create_string_buffer(96)
        ctypes.set_errno(0)
        count=libproc.proc_pidinfo(row['pid'],4,0,task_buffer,96)
        row['proc_pidinfo_return']=count
        row['proc_pidinfo_errno']=ctypes.get_errno()
        if count==96:
            row['vm_observation']=dict(virtual_bytes=int.from_bytes(task_buffer.raw[:8],'little'),
                resident_bytes=int.from_bytes(task_buffer.raw[8:16],'little'),
                scope='Existing process read only; no limits or signals changed')
        path=Path(row['executable_path'])
        if path.is_absolute() and path.is_file():
            key=str(path.resolve())
            if key not in identities:
                st=path.stat();h=hashlib.sha256()
                if st.st_size>512<<20:
                    raise RuntimeError('bounded executable identity read exceeded')
                with path.open('rb') as stream:
                    for block in iter(lambda:stream.read(1<<18),b''):h.update(block)
                if (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns)!=(lambda q:(q.st_dev,q.st_ino,q.st_size,q.st_mtime_ns))(path.stat()):
                    raise RuntimeError('runtime executable changed during read')
                identities[key]=dict(bytes=st.st_size,sha256=h.hexdigest(),mtime_ns=st.st_mtime_ns)
            row['resolved_executable']=key
            row['identity']=identities[key]
            row['identity_scope']='Stable current file at proc_pidpath; not a read of mapped executable pages'
    now=resource.getrusage(resource.RUSAGE_CHILDREN)
    report=dict(schema='hepta.darwin.original-limit-probe.v1',complete=proc.returncode==0,
        probe_pid=os.getpid(),python=sys.executable,python_version=sys.version,
        kernel_release=platform.release(),kernel_version=platform.version(),machine=platform.machine(),
        child_exit_code=proc.returncode,child=child,child_stderr=proc.stderr.decode(),
        parent_limits_before=before,parent_limits_after=after,parent_limits_unchanged=before==after,
        runtime_process_identities=candidates,runtime_or_config_changes=0,model_calls=0,
        elapsed_wall_seconds=time.monotonic()-START,
        child_cpu_user_seconds=now.ru_utime-usage.ru_utime,
        child_cpu_system_seconds=now.ru_stime-usage.ru_stime)
    print(json.dumps(report,sort_keys=True),flush=True)


if __name__=='__main__':
    main()
