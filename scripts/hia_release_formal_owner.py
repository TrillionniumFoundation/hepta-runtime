#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Disposable Linux owner for one original formal workflow run step.

This is lifecycle custody of ordinary descendants, including other sessions.
It is not a sandbox for privileged processes, PID namespaces or interference.
Only this fresh supervisor becomes a subreaper; the release caller never does.
"""
from __future__ import annotations
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import time

SCHEMA='hepta.runtime.release-formal-step-owner.v1'
MAX_CHILDREN=4096
MAX_EVENTS=16384


def require(value,message):
    if not value:raise ValueError(message)


def canonical(value):
    return (json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()


def unique(pairs):
    value={}
    for key,item in pairs:
        require(key not in value,'duplicate owner request field');value[key]=item
    return value


def read_source(path,limit=1<<20):
    path=Path(path)
    require(path.is_absolute() and path.resolve(strict=True)==path,'canonical owner input path required')
    before=path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_size<=limit,'ordinary owner input required')
    def identity(info):
        return tuple(getattr(info,k) for k in ('st_dev','st_ino','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns'))
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        require(identity(os.fstat(fd))==identity(before),'owner input changed before open')
        raw=b''
        while len(raw)<=before.st_size:
            chunk=os.read(fd,min(1<<20,before.st_size+1-len(raw)))
            if not chunk:break
            raw+=chunk
        require(len(raw)==before.st_size and identity(os.fstat(fd))==identity(before)==identity(path.lstat()),
                'owner input changed during capture')
        return raw
    finally:os.close(fd)


def child_identity(pid):
    raw=Path('/proc/%d/stat'%pid).read_bytes()
    require(len(raw)<=65536 and raw.startswith((str(pid)+' (').encode()),'invalid owned child identity')
    end=raw.rfind(b')');fields=raw[end+2:].split()
    require(end>=0 and len(fields)>=20,'incomplete owned child identity')
    result={'pid':pid,'ppid':int(fields[1]),'pgid':int(fields[2]),'sid':int(fields[3]),'start_ticks':int(fields[19])}
    require(result['ppid']==os.getpid(),'child is no longer a direct owned child')
    return result


def children():
    tasks=list(Path('/proc/self/task').iterdir())
    require(len(tasks)==1 and tasks[0].name==str(os.getpid()),'owner must remain single-threaded')
    try:
        with (tasks[0]/'children').open('rb') as stream:raw=stream.read(MAX_CHILDREN*12+1)
    except FileNotFoundError:
        entries=[p for p in Path('/proc').iterdir() if p.name.isdigit()]
        require(len(entries)<=16384,'process metadata bound exceeded')
        found=[]
        for entry in entries:
            try:
                raw=(entry/'stat').read_bytes();fields=raw[raw.rfind(b')')+2:].split()
                if len(fields)>=20 and int(fields[1])==os.getpid():found.append(int(entry.name))
            except (FileNotFoundError,ProcessLookupError):continue
        require(len(found)<=MAX_CHILDREN,'owned child bound exceeded')
        return found
    require(len(raw)<=MAX_CHILDREN*12,'owned child listing bound exceeded')
    words=raw.split()
    require(len(words)<=MAX_CHILDREN and all(v.isdigit() for v in words),'malformed owned child listing')
    found=[int(v) for v in words]
    require(len(found)==len(set(found)) and all(0<v<=2147483647 for v in found),'invalid owned child PID')
    return found


def configure(parent):
    require(sys.platform=='linux' and all(hasattr(os,n) for n in ('waitid','P_ALL','P_PID','WEXITED','WNOHANG','WNOWAIT')),
            'Linux non-reaping child observation required')
    require(signal.getsignal(signal.SIGCHLD)==signal.SIG_DFL and not children(),'fresh owner required')
    libc=ctypes.CDLL(None,use_errno=True);libc.prctl.restype=ctypes.c_int
    require(libc.prctl(36,1,0,0,0)==0,'subreaper unavailable')
    actual=ctypes.c_int()
    require(libc.prctl(37,ctypes.byref(actual),0,0,0)==0 and actual.value==1,'subreaper readback differs')
    require(libc.prctl(1,signal.SIGTERM,0,0,0)==0 and os.getppid()==parent,'original parent changed')


def observe(pid):
    info=os.waitid(os.P_PID,pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
    require(info is None or info.si_pid==pid,'terminal observation names another child')
    return info


def validate(request):
    require(set(request)=={'schema','command','cwd','script','streams','parent_pid','started_ns','deadline_ns',
                           'cleanup_seconds','implementation','receipt_path'} and request['schema']==SCHEMA,
            'closed formal step owner request required')
    for key in ('parent_pid','started_ns','deadline_ns'):
        require(type(request[key]) is int and request[key]>0,'positive owner identity and clock required')
    require(0<request['deadline_ns']-request['started_ns']<=1200*1000000000
            and request['cleanup_seconds']==3,'original bounded profile and three-second cleanup required')
    implementation=request['implementation'];actual=Path(__file__).absolute()
    require(set(implementation)=={'path','bytes','sha256'} and implementation['path']==str(actual),'fixed owner implementation path required')
    raw=read_source(actual)
    require(implementation['bytes']==len(raw) and implementation['sha256']==hashlib.sha256(raw).hexdigest(),
            'owner implementation bytes differ')
    script=request['script']
    require(set(script)=={'path','bytes','sha256'},'original run script pin required')
    raw=read_source(script['path'])
    require(script['bytes']==len(raw) and script['sha256']==hashlib.sha256(raw).hexdigest()
            and request['command']==['/usr/bin/bash','-e',script['path']],'original bash run bytes required')
    cwd=Path(request['cwd'])
    require(cwd.is_absolute() and cwd.resolve(strict=True)==cwd and cwd.is_dir(),'canonical Core working directory required')
    streams=request['streams'];require(set(streams)=={'stdout','stderr'},'both private original streams required')
    require(streams['stdout']['fd']!=streams['stderr']['fd'],'distinct original stream descriptors required')
    for row in streams.values():
        require(set(row)=={'fd','dev','ino','mode','size','nlink'} and type(row['fd']) is int and row['fd']>=3,
                'owned stream descriptor required')
        info=os.fstat(row['fd'])
        actual={'dev':info.st_dev,'ino':info.st_ino,'mode':info.st_mode,'size':info.st_size,'nlink':info.st_nlink}
        require(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_size==0
                and actual=={k:row[k] for k in actual},'original empty stream descriptor changed')
    receipt=Path(request['receipt_path'])
    require(receipt.is_absolute() and receipt.parent.resolve(strict=True)==receipt.parent
            and not receipt.exists() and not receipt.is_symlink(),'fresh owner receipt path required')


def supervise(request):
    interrupted=[]
    def notice(number,frame):interrupted.append(number)
    signal.signal(signal.SIGTERM,notice);signal.signal(signal.SIGINT,notice)
    report={'schema':SCHEMA,'status':'OWNER_FAILED','supervisor_pid':os.getpid(),'parent_pid':os.getppid(),
            'qualification_pid':None,'qualification_started':False,'returncode':None,'exit_observed_before_deadline':False,
            'timed_out':False,'interrupted_signals':interrupted,'subreaper_enabled':False,'events':[],
            'event_overflow':False,'direct_and_adopted_children':[],'owner_error':None,
            'historical_descendant_inventory_complete':False,'receipt_authorizes_execution':False,
            'cleanup':{'complete':False,'observed_echild':False,'leader_reaped':False,
                       'deadline_exceeded':False,'errors':[],'remaining_direct_children':None,'elapsed_ns':None}}
    process=None;known={};signalled=set()
    def event(kind,**values):
        if len(report['events'])<MAX_EVENTS:report['events'].append({'kind':kind,'monotonic_ns':time.monotonic_ns(),**values})
        else:report['event_overflow']=True
    def remember(pid):
        item=child_identity(pid);key=(pid,item['start_ticks'])
        if key not in known:
            require(len(known)<MAX_CHILDREN,'total owned child observation bound exceeded')
            known[key]=item;report['direct_and_adopted_children'].append(item);event('owned_child_observed',**item)
        return key

    try:
        configure(request['parent_pid']);report['subreaper_enabled']=True
        require(not interrupted,'parent or operator interrupted before launch')
        now=time.monotonic_ns();require(request['started_ns']<=now,'owner clock is from the future')
        if now>=request['deadline_ns']:report['timed_out']=True
        else:
            process=subprocess.Popen(request['command'],cwd=request['cwd'],stdin=subprocess.DEVNULL,
                stdout=request['streams']['stdout']['fd'],stderr=request['streams']['stderr']['fd'],close_fds=True)
            report['qualification_started']=True;report['qualification_pid']=process.pid
            event('qualification_started',pid=process.pid);remember(process.pid)
            while not interrupted:
                info=observe(process.pid);now=time.monotonic_ns()
                if now>=request['deadline_ns']:report['timed_out']=True;break
                if info is not None:
                    report['exit_observed_before_deadline']=True
                    event('qualification_exit_observed',pid=info.si_pid,si_code=info.si_code,si_status=info.si_status)
                    break
                time.sleep(min(0.01,(request['deadline_ns']-now)/1e9))
    except BaseException as error:report['owner_error']=type(error).__name__+': '+str(error)[:256]
    finally:
        cleanup=report['cleanup'];started=time.monotonic_ns();deadline=started+3000000000
        # Every signalled PID is an unreaped direct child. Killing a live parent
        # adopts its children here, including descendants which used setsid().
        while report['subreaper_enabled']:
            if time.monotonic_ns()>=deadline:cleanup['deadline_exceeded']=True;break
            try:
                for pid in children():
                    key=remember(pid);info=observe(pid)
                    if info is None and key not in signalled:
                        try:
                            os.kill(pid,signal.SIGKILL);signalled.add(key)
                            event('owned_child_sigkill',pid=pid,start_ticks=key[1])
                        except ProcessLookupError:require(observe(pid) is not None,'owned child disappeared without terminal observation')
                while True:
                    try:info=os.waitid(os.P_ALL,0,os.WEXITED|os.WNOHANG|os.WNOWAIT)
                    except ChildProcessError:cleanup['observed_echild']=True;break
                    if info is None:break
                    key=remember(info.si_pid);pid,status=os.waitpid(info.si_pid,os.WNOHANG)
                    require(pid==info.si_pid,'terminal child was not reaped')
                    code=os.waitstatus_to_exitcode(status)
                    event('owned_child_reaped',pid=pid,start_ticks=key[1],returncode=code)
                    if process is not None and pid==process.pid:
                        process.returncode=code;report['returncode']=code;cleanup['leader_reaped']=True
                if cleanup['observed_echild']:
                    cleanup['deadline_exceeded']=time.monotonic_ns()>=deadline
                    cleanup['complete']=not cleanup['deadline_exceeded'] and not cleanup['errors'] and not children()
                    break
            except BaseException as error:
                cleanup['errors'].append(type(error).__name__+': '+str(error)[:256]);break
            time.sleep(min(0.01,max(0,deadline-time.monotonic_ns())/1e9))
        cleanup['elapsed_ns']=time.monotonic_ns()-started
        try:cleanup['remaining_direct_children']=children()
        except BaseException as error:
            cleanup['errors'].append(type(error).__name__);cleanup['complete']=False
        if not cleanup['complete'] or report['event_overflow']:report['status']='CLEANUP_HOLD'
        elif report['owner_error'] is not None:report['status']='OWNER_FAILED'
        elif interrupted:report['status']='FORMAL_STEP_INTERRUPTED'
        elif report['timed_out']:report['status']='FORMAL_STEP_TIMEOUT'
        elif report['returncode']==0 and report['exit_observed_before_deadline']:report['status']='OWNED_FORMAL_STEP_COMPLETED'
        else:report['status']='FORMAL_STEP_FAILED'
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--request',required=True,type=Path)
    parser.add_argument('--request-sha256',required=True)
    args=parser.parse_args()
    raw=read_source(args.request,262144)
    require(hashlib.sha256(raw).hexdigest()==args.request_sha256,'original owner request bytes differ')
    request=json.loads(raw,object_pairs_hook=unique);validate(request)
    result=supervise(request)
    result.update(request_sha256=args.request_sha256,implementation=request['implementation'],
                  script=request['script'],deadline_ns=request['deadline_ns'],cleanup_seconds=3)
    destination=Path(request['receipt_path'])
    fd=os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as stream:stream.write(canonical(result));stream.flush();os.fsync(stream.fileno())
    return 0 if result['status']=='OWNED_FORMAL_STEP_COMPLETED' else 1


if __name__=='__main__':raise SystemExit(main())




