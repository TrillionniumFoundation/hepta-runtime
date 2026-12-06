#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Owned, isolated test processes for the fixed std entropy capability."""
import ctypes
import fcntl
import json
import mmap
import os
import select
import signal
import stat
import struct
import time
import traceback

MASK=(1<<64)-1
INVALID=0xffffffff
SHORT=0xfffffffe
RESOURCE=0xfffffffc
CALL=0xfffffff0
REQUEST=int.from_bytes(b'HPRSEQ01','little')
RESPONSE=int.from_bytes(b'HPRSER01','little')
EFFECT=int.from_bytes(b'HPRSEX01','little')


class Flat:
    def __init__(self,raw,symbols):
        page=mmap.PAGESIZE;usable=(len(raw)+page-1)//page*page
        self.memory=mmap.mmap(-1,usable+2*page,flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS)
        self.base=ctypes.addressof(ctypes.c_char.from_buffer(self.memory))
        self.address=self.base+page;self.size=len(raw);self.symbols=symbols
        self.libc=ctypes.CDLL(None)
        self.libc.mprotect.argtypes=(ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int)
        self.libc.mprotect.restype=ctypes.c_int
        assert self.libc.mprotect(self.base,page,0)==0
        assert self.libc.mprotect(self.address+usable,page,0)==0
        ctypes.memmove(self.address,raw,len(raw))
        assert self.libc.mprotect(self.address,usable,5)==0
        assert self.read()==raw
    def read(self):return ctypes.string_at(self.address,self.size)
    def function(self,name,arguments):
        offset=self.symbols[name];assert type(offset) is int and 0<=offset<self.size
        return ctypes.CFUNCTYPE(ctypes.c_uint64,*arguments)(self.address+offset)
    def close(self):self.memory.close()


def configure_library(library):
    table={
        'hia_std_entropy_fixture_config':(ctypes.c_void_p,ctypes.c_uint64),
        'hia_std_entropy_fixture_arm':(), 'hia_std_entropy_fixture_disarm':(),
        'hia_std_entropy_fixture_count':(), 'hia_std_entropy_fixture_used':(),
        'hia_std_entropy_fixture_error':(), 'hia_std_entropy_fixture_fd':(),
        'hia_std_entropy_fixture_event':(ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64),
        'runtime_pool_std_entropy_anchor_init_native':(ctypes.c_void_p,),
        'runtime_pool_std_entropy_anchor_validate_native':(ctypes.c_void_p,),
        'runtime_pool_std_entropy_native':(ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint64)}
    for name,args in table.items():
        function=getattr(library,name);function.argtypes=args;function.restype=ctypes.c_uint64
    library.hia_std_entropy_fixture_close_stdin.argtypes=()
    library.hia_std_entropy_fixture_close_stdin.restype=ctypes.c_int64


def event(raw):
    assert len(raw)==80
    fields=struct.unpack_from('<8Q',raw)
    return dict(kind=fields[0],arg=fields[1],requested=fields[2],value=fields[3],
        errno=fields[4],extent=fields[5],tid=fields[6],fd_token=fields[7],bytes_hex=raw[64:].hex())


def descriptor(raw):
    assert len(raw)==80
    words=list(struct.unpack_from('<8Q',raw))
    assert words[0]==RESPONSE and words[5]==16 and words[7]==0
    assert words[1] in (0,1) and 0<=words[2]<=4 and words[3]<=4095 and words[4]<=16
    assert (words[1]==0)==(words[2]==0)
    return dict(status=words[1],kind=words[2],errno=words[3],filled=words[4],
        requested=words[5],aux=words[6],bytes_hex=raw[64:].hex())


def owned_fork(body,timeout=5):
    """Only the direct child created here is waited on or terminated."""
    read_fd,write_fd=os.pipe2(os.O_CLOEXEC)
    parent=os.getpid();uid=os.getuid();began=time.monotonic();pid=os.fork()
    if pid==0:
        os.close(read_fd);code=0
        try:
            assert os.getppid()==parent and os.getuid()==uid
            result=dict(status='PASS',pid=os.getpid(),ppid=parent,uid=uid,result=body())
        except BaseException:
            result=dict(status='FAIL',pid=os.getpid(),ppid=parent,uid=uid,traceback=traceback.format_exc());code=1
        raw=json.dumps(result,sort_keys=True,allow_nan=False).encode()
        try:
            at=0
            while at<len(raw):
                count=os.write(write_fd,raw[at:]);assert count>0;at+=count
            os.close(write_fd)
        finally:os._exit(code)
    os.close(write_fd);os.set_blocking(read_fd,False)
    received=bytearray();status=None;eof=False;expired=False
    try:
        while not eof:
            remaining=timeout-(time.monotonic()-began)
            if remaining<=0:expired=True;raise TimeoutError('owned entropy child deadline')
            ready,_,_=select.select([read_fd],[],[],min(remaining,0.05))
            if ready:
                chunk=os.read(read_fd,65536)
                if chunk:received.extend(chunk);assert len(received)<=1<<20
                else:eof=True
            if status is None:
                observed,word=os.waitpid(pid,os.WNOHANG)
                if observed:assert observed==pid;status=word
        if status is None:
            observed,status=os.waitpid(pid,0);assert observed==pid
        try:
            parsed=json.loads(received)
            assert parsed['pid']==pid and parsed['ppid']==parent and parsed['uid']==uid
            parsed['child_identity_reported']=True
        except (ValueError,KeyError,TypeError):
            parsed=dict(status='FAIL',pid=pid,ppid=parent,uid=uid,
                child_identity_reported=False,transport_error='child did not return a complete JSON result',
                partial_output_hex=bytes(received).hex())
        parsed.update(wait_status=status,returncode=os.waitstatus_to_exitcode(status),
            timed_out=False,timeout_seconds=timeout,elapsed_seconds=time.monotonic()-began,
            direct_owned_child_terminal=True)
        return parsed,bytes(received)
    finally:
        os.close(read_fd)
        if status is None:
            # This PID remains our unreaped direct child, so it cannot be reused.
            try:os.kill(pid,signal.SIGKILL)
            except ProcessLookupError:pass
            observed,status=os.waitpid(pid,0);assert observed==pid
        if expired:assert os.WIFSIGNALED(status) or os.WIFEXITED(status)


def native_case(library,image,case):
    steps=b''.join(struct.pack('<6Q',*row) for row in case['steps'])
    table=ctypes.create_string_buffer(steps,len(steps))
    assert library.hia_std_entropy_fixture_config(ctypes.addressof(table),len(steps))==0
    anchor=(ctypes.c_uint64*8)();address=ctypes.addressof(anchor)
    assert library.runtime_pool_std_entropy_anchor_init_native(address)==0
    assert library.runtime_pool_std_entropy_anchor_validate_native(address)==0
    close_result=library.hia_std_entropy_fixture_close_stdin() if case['close_stdin'] else 0
    assert close_result==0
    rows=[];entry=ctypes.cast(image._entry,ctypes.c_void_p).value
    for _ in range(case['calls']):
        output=(ctypes.c_ubyte*80)(*([0xa5]*80))
        before=int(library.hia_std_entropy_fixture_count())
        assert library.hia_std_entropy_fixture_arm()==0
        try:code=int(library.runtime_pool_std_entropy_native(entry,address,ctypes.addressof(output),80))
        finally:assert library.hia_std_entropy_fixture_disarm()==0
        after=int(library.hia_std_entropy_fixture_count());raw=bytes(output)
        assert code==80,(code,raw.hex())
        rows.append(dict(code=code,frame_hex=raw.hex(),descriptor=descriptor(raw),begin=before,end=after))
    count=int(library.hia_std_entropy_fixture_count());events=[]
    for i in range(count):
        raw=(ctypes.c_ubyte*80)();assert library.hia_std_entropy_fixture_event(i,ctypes.addressof(raw),80)==0
        events.append(event(bytes(raw)))
    token=int(library.hia_std_entropy_fixture_fd());fd_observation=None
    if token:
        fd=token-1;st=os.fstat(fd)
        fd_observation=dict(fd=fd,cloexec=bool(fcntl.fcntl(fd,fcntl.F_GETFD)&fcntl.FD_CLOEXEC),
            character_device=stat.S_ISCHR(st.st_mode),rdev=st.st_rdev,mode=stat.S_IMODE(st.st_mode),
            target=os.readlink('/proc/self/fd/'+str(fd)))
        assert fd_observation['cloexec'] and fd_observation['character_device']
        assert fd_observation['target']=='/dev/urandom'
        if case['close_stdin']:assert fd==0
    assert library.runtime_pool_std_entropy_anchor_validate_native(address)==0
    return dict(calls=rows,events=events,used=int(library.hia_std_entropy_fixture_used()),
        fixture_error=int(library.hia_std_entropy_fixture_error()),fd_token=token,
        close_result=close_result,fd_observation=fd_observation,anchor_hex=bytes(anchor).hex())


def production_case(flat,image):
    init=flat.function('runtime_pool_std_entropy_anchor_init_native',(ctypes.c_void_p,))
    call=flat.function('runtime_pool_std_entropy_native',
        (ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint64))
    anchor=(ctypes.c_uint64*8)();assert init(ctypes.addressof(anchor))==0
    rows=[]
    for _ in range(4):
        output=(ctypes.c_ubyte*80)();code=int(call(ctypes.cast(image._entry,ctypes.c_void_p),
            ctypes.addressof(anchor),ctypes.addressof(output),80))
        assert code==80;value=descriptor(bytes(output));assert value['status']==0
        rows.append(dict(code=code,frame_hex=bytes(output).hex(),descriptor=value))
    return dict(rows=rows,real_kernel_entropy=True,independent_entropy_values_compared_for_equality=False)


def production_retire_control(flat,image,*,pending,close_stdin):
    init=flat.function('runtime_pool_std_entropy_anchor_init_native',(ctypes.c_void_p,))
    call=flat.function('runtime_pool_std_entropy_native',
        (ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint64))
    anchor=(ctypes.c_uint64*8)();assert init(ctypes.addressof(anchor))==0
    if close_stdin:os.close(0)
    sequence=[];opened=[];callback_errors=[]
    signature=ctypes.CFUNCTYPE(ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,
        ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64)
    def fault(_s,n,_o,oc,w,wc):
        assert n==64 and oc==80 and wc==4096
        index=len(sequence)
        if index:
            ack=list(struct.unpack('<16Q',ctypes.string_at(w+256,128)));sequence.append(dict(ack=ack))
        else:sequence.append(dict(initial=True))
        if index==0:kind,a=3,0
        elif index==1:kind,a=5,0
        elif index==2 and pending:kind,a=6,0
        else:
            if pending:
                ack=sequence[-1]['ack'];assert ack[11:13]==[0,0] and ack[10]<=2147483647
                opened.append(ack[10]);assert os.fstat(ack[10]).st_rdev==os.stat('/dev/urandom').st_rdev
            return 80+(1<<32)
        words=[EFFECT,index+1,kind,a,0,0,0,0,0,0,0,0,0,0,0,0]
        ctypes.memmove(w+256,struct.pack('<16Q',*words),128)
        return CALL
    def checked_fault(*args):
        try:return fault(*args)
        except BaseException:
            callback_errors.append(traceback.format_exc());return INVALID
    callback=signature(checked_fault);output=(ctypes.c_ubyte*80)(*([0xa5]*80))
    code=int(call(ctypes.cast(callback,ctypes.c_void_p),ctypes.addressof(anchor),ctypes.addressof(output),80))
    assert not callback_errors,callback_errors
    assert code==INVALID and bytes(output)==b'\xa5'*80
    state=struct.unpack_from('<I',bytes(anchor),24)[0];assert state==2
    for fd in opened:
        try:fcntl.fcntl(fd,fcntl.F_GETFD)
        except OSError as e:assert e.errno==9
        else:raise AssertionError('unpublished owned descriptor leaked')
    if pending and close_stdin:assert opened==[0]
    # The same process anchor remains usable after forced-Once poisoning.
    code=int(call(ctypes.cast(image._entry,ctypes.c_void_p),ctypes.addressof(anchor),ctypes.addressof(output),80))
    final=descriptor(bytes(output));assert code==80 and final['status']==0
    assert struct.unpack_from('<I',bytes(anchor),24)[0]==0
    fd=struct.unpack_from('<i',bytes(anchor),28)[0];assert fd>=0
    assert fcntl.fcntl(fd,fcntl.F_GETFD)&fcntl.FD_CLOEXEC
    return dict(rejected_full_u64=80+(1<<32),code=INVALID,pending=pending,
        close_stdin=close_stdin,opened_before_rejection=opened,all_unpublished_fds_closed=True,
        once_after_rejection=state,real_same_anchor_retry=final,committed_fd=fd,sequence=sequence)
