#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Test-only one-call faults in this process's own ordinary-user children.

The admitted executables and every instruction/data byte remain unchanged.
Faults suppress exactly one selected syscall before its side effect and replace
that call's errno. close controls execute the real close before replacing its
return, preserving Linux's released-descriptor semantics. No other process,
signal disposition, timeout, environment, or file is changed by this observer.
"""
import ctypes
import errno
import os
import signal
import struct
import threading
import traceback

U64=(1<<64)-1
LIBC=ctypes.CDLL(None,use_errno=True)
LIBC.ptrace.argtypes=[ctypes.c_ulong,ctypes.c_ulong,ctypes.c_void_p,ctypes.c_void_p]
LIBC.ptrace.restype=ctypes.c_long

class Registers(ctypes.Structure):
    _fields_=[(k,ctypes.c_ulonglong) for k in (
        'r15','r14','r13','r12','rbp','rbx','r11','r10','r9','r8','rax','rcx','rdx',
        'rsi','rdi','orig_rax','rip','cs','eflags','rsp','ss','fs_base','gs_base',
        'ds','es','fs','gs')]

def ptrace(request,pid,address=0,data=0):
    ctypes.set_errno(0)
    value=LIBC.ptrace(request,pid,address,data)
    error=ctypes.get_errno()
    if value==-1 and error:raise OSError(error,os.strerror(error),(request,pid))
    return value

def cstring(pid,address):
    if not address:return None
    raw=bytearray()
    base=address&~7;skip=address-base
    for at in range(0,8200,8):
        part=struct.pack('<Q',ptrace(2,pid,base+at,0)&U64)[skip if at==0 else 0:]
        if b'\0' in part:return bytes(raw)+part.split(b'\0',1)[0]
        raw.extend(part)
    raise AssertionError('own-child path exceeded the bounded observer span')

class Fault:
    def __init__(self,pid,kind,parent,root_path=None):
        # Only the exact Popen child supplied by the qualification controller.
        with open('/proc/'+str(pid)+'/status') as stream:
            status=dict(line.rstrip().split(':',1) for line in stream if ':' in line)
        assert int(status['PPid'])==os.getpid() and int(status['Uid'].split()[0])==os.geteuid()
        self.pid,self.kind,self.parent=pid,kind,os.fsencode(parent)
        self.root_path=None if root_path is None else os.fsencode(root_path)
        self.root_fd=None;self.parent_fd=None;self.stat_calls=0
        self.fd_paths={};self.profile_parent_fd=None;self.profile_parent_stamped=False
        self.profile_done=root_path is not None
        self.rows=[];self.injections=0;self.error=None
        self.ready=threading.Event();self.stop=threading.Event();self.attached=False
        self.thread=threading.Thread(target=self.run,name='private-root-own-child-observer')

    def start(self):
        self.thread.start()
        assert self.ready.wait(10),'ptrace attach did not reach its own-child stop'
        if self.error:raise AssertionError(self.error)
        return self

    def finish(self):
        self.stop.set()
        self.thread.join(10)
        assert not self.thread.is_alive(),'own-child observer did not detach'
        if self.error:raise AssertionError(self.error)
        return dict(kind=self.kind,pid=self.pid,injections=self.injections,syscalls=self.rows,
            text_and_data_unchanged=True,only_owned_child=True,detached=True)

    def entry(self,regs):
        nr=regs.orig_rax;a=[regs.rdi,regs.rsi,regs.rdx,regs.r10,regs.r8,regs.r9]
        path=None
        if nr in (257,258,262,332):path=cstring(self.pid,a[1])
        elif nr==84:path=cstring(self.pid,a[0])
        resolved=None
        if nr==257 and path is not None:
            if path.startswith(b'/'):resolved=path
            elif a[0] in self.fd_paths:resolved=self.fd_paths[a[0]].rstrip(b'/')+b'/'+path
        root_name=path is not None and path.startswith(b'hp-o-')
        root_path=path is not None and path.startswith(self.parent+b'/hp-o-')
        any_fd_stat=nr in (5,262,332) and (nr==5 or path==b'')
        fd_stat=(nr in (5,262,332) and a[0]==self.root_fd and
            (nr==5 or path==b''))
        if any_fd_stat and a[0]==self.profile_parent_fd:self.profile_parent_stamped=True
        if fd_stat:self.stat_calls+=1
        row=dict(number=nr,args=a)
        if path is not None:row['path_hex']=path.hex()
        if resolved is not None:row['resolved_path_hex']=resolved.hex()
        if any_fd_stat and a[0] in self.fd_paths:row['owned_fd_path_hex']=self.fd_paths[a[0]].hex()
        row['profile_verified_before_call']=self.profile_done
        relevant=(nr==318 or nr==3 and a[0] in (self.parent_fd,self.root_fd) or fd_stat or
            path in (b'/',self.parent,os.path.basename(self.parent)) or root_name or root_path)
        row['relevant']=relevant;row['fault_errno']=None;row['execute_original_syscall']=True
        if not self.injections:
            target=False;error=errno.EINTR;after=False
            if self.kind=='open-root-eintr':target=self.profile_done and nr==257 and path==b'/'
            elif self.kind=='open-parent-eintr':target=self.profile_done and nr==257 and resolved==self.parent and self.root_fd is None and a[2]==722944
            elif self.kind=='entropy-eio':target=nr==318 and a[1]==16;error=errno.EIO
            elif self.kind in ('mkdir-eintr','mkdir-eexist'):
                target=nr==258 and root_name;error=errno.EEXIST if self.kind.endswith('eexist') else errno.EINTR
            elif self.kind=='open-created-eintr':target=nr==257 and root_name
            elif self.kind in ('metadata-create-eio','metadata-verify-eio'):
                target=fd_stat and self.stat_calls==(1 if self.kind=='metadata-create-eio' else 2);error=errno.EIO
            elif self.kind=='root-path-stat-eio':
                target=any_fd_stat and self.root_path is not None and self.fd_paths.get(a[0])==self.root_path and a[0]!=self.root_fd;error=errno.EIO
            elif self.kind=='parent-stat-eio':
                target=any_fd_stat and self.fd_paths.get(a[0])==self.parent and self.root_fd is not None;error=errno.EIO
            elif self.kind in ('remove-eintr','drop-eintr'):target=nr==84 and root_path
            elif self.kind=='close-parent-eintr':target=nr==3 and a[0]==self.parent_fd and self.root_fd is not None;after=True
            elif self.kind=='close-root-eintr':target=nr==3 and a[0]==self.root_fd;after=True
            elif self.kind=='none':pass
            else:raise AssertionError(self.kind)
            if target:
                self.injections+=1;row['fault_errno']=error;row['execute_original_syscall']=after
                row['relevant']=True
                if not after:
                    regs.orig_rax=U64;ptrace(13,self.pid,0,ctypes.byref(regs))
        return row

    def exit(self,row,regs):
        actual=ctypes.c_longlong(regs.rax).value
        row['kernel_return']=actual
        if row['fault_errno'] is not None:
            if row['execute_original_syscall']:assert actual==0,'close fault must follow an actual successful close'
            else:assert actual==-errno.ENOSYS,'the selected syscall must have been suppressed before effects'
            regs.rax=(-row['fault_errno'])&U64;regs.orig_rax=row['number']
            ptrace(13,self.pid,0,ctypes.byref(regs))
        result=ctypes.c_longlong(regs.rax).value;row['delivered_return']=result
        path=bytes.fromhex(row['path_hex']) if 'path_hex' in row else None
        resolved=bytes.fromhex(row['resolved_path_hex']) if 'resolved_path_hex' in row else None
        if row['number']==257 and actual>=0 and row['fault_errno'] is None:
            if resolved is not None:self.fd_paths[actual]=resolved
            if resolved==self.parent:
                if not self.profile_done:self.profile_parent_fd=actual
                elif self.parent_fd is None:self.parent_fd=actual
            if path is not None and path.startswith(b'hp-o-') and self.root_fd is None:
                self.root_fd=actual;self.root_path=self.parent+b'/'+path
        if row['number']==3 and actual==0:
            fd=row['args'][0];self.fd_paths.pop(fd,None)
            if fd==self.profile_parent_fd and self.profile_parent_stamped:
                self.profile_done=True;self.profile_parent_fd=None
        if row['relevant']:
            row.pop('relevant');self.rows.append(row)

    def run(self):
        pending=None;stopped=False;interrupted=False
        try:
            ptrace(0x4206,self.pid,0,1) # SEIZE; TRACESYSGOOD, no stop or signal changes.
            self.attached=True;ptrace(0x4207,self.pid,0,0)
            who,status=os.waitpid(self.pid,0x40000000)
            assert who==self.pid and os.WIFSTOPPED(status)
            stopped=True;ptrace(24,self.pid,0,0);stopped=False;self.ready.set()
            while True:
                # Linux binds ptrace to this tracer TID, not merely our TGID.
                # The same thread that seized the child must interrupt it when
                # it is asleep in the original next-request read.
                if self.stop.is_set() and not interrupted:
                    ptrace(0x4207,self.pid,0,0);interrupted=True
                who,status=os.waitpid(self.pid,0x40000000|os.WNOHANG)
                if who==0:
                    self.stop.wait(0.0005)
                    continue
                assert who==self.pid
                if not os.WIFSTOPPED(status):raise AssertionError(('own child exited during observation',status))
                stopped=True
                if self.stop.is_set():break
                sig=os.WSTOPSIG(status)
                if sig==(signal.SIGTRAP|0x80):
                    info=ctypes.create_string_buffer(128)
                    size=ptrace(0x420e,self.pid,ctypes.sizeof(info),ctypes.byref(info))
                    assert size>=24
                    op=info.raw[0]
                    regs=Registers();ptrace(12,self.pid,0,ctypes.byref(regs))
                    if op==1:
                        assert struct.unpack_from('<I',info.raw,4)[0]==0xc000003e
                        assert pending is None
                        pending=self.entry(regs)
                    elif op==2:
                        if pending is not None:self.exit(pending,regs);pending=None
                    else:raise AssertionError(('unexpected syscall stop',op))
                    sig=0
                elif sig==signal.SIGTRAP and status>>16==128:sig=0
                ptrace(24,self.pid,0,sig);stopped=False
        except BaseException:
            self.error=traceback.format_exc();self.ready.set()
        finally:
            if self.attached:
                try:
                    if not stopped:
                        ptrace(0x4207,self.pid,0,0)
                        _,status=os.waitpid(self.pid,0x40000000)
                        assert os.WIFSTOPPED(status)
                    ptrace(17,self.pid,0,0);self.attached=False
                except BaseException:
                    self.error=(self.error or '')+traceback.format_exc()
