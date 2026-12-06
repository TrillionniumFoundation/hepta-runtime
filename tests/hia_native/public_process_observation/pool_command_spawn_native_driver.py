#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Test-only observer of the real std-spawn handoff; no child callbacks."""
import argparse,ctypes,fcntl,hashlib,json,os,signal,struct,sys
from pathlib import Path
from types import ModuleType

SUPPORT='834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60'
PREFLIGHT='3fd9a1550d6095b291e8961ca3428218f9779dd7c05ada9c6cf147b22e49ea99'
INVALID=0xffffffff
PTR=ctypes.c_void_p
U64=ctypes.c_uint64

class Handoff(ctypes.Structure):
    _fields_=[('pid',U64),('stdin_fd',ctypes.c_int64),('stdout_fd',ctypes.c_int64),
        ('stderr_fd',ctypes.c_int64),('cached',U64),('pidfd',U64),('reserved',U64*2)]

def census():
    values={}
    for name in os.listdir('/proc/self/fd'):
        fd=int(name)
        try: values[fd]=(os.readlink('/proc/self/fd/'+name),fcntl.fcntl(fd,fcntl.F_GETFD),fcntl.fcntl(fd,fcntl.F_GETFL))
        except OSError: pass
    return values

def readall(fd):
    out=bytearray()
    try:
        while True:
            try: raw=os.read(fd,65536)
            except InterruptedError: continue
            if not raw: return list(out)
            out.extend(raw)
    finally: os.close(fd)

def reap(pid):
    while True:
        try:
            got,status=os.waitpid(pid,0);assert got==pid;return status
        except InterruptedError: pass

def mapped_files(guard,image,expected):
    for line in Path('/proc/self/maps').read_text().splitlines():
        fields=line.split(maxsplit=5)
        if len(fields)<6: continue
        span,perms,offset,dev,inode,name=fields
        if name.startswith('/memfd:hepta-runtime-native'):
            first,last=[int(x,16) for x in span.split('-')]
            assert first==image._address and last>=first+image._size and 'r' in perms and 'x' in perms and 'w' not in perms
            assert guard_pin(ctypes.string_at(image._address,image._size))==expected
        elif name.startswith('/'):
            assert not name.endswith(' (deleted)'),name
            guard.capture(Path(name).resolve(strict=True))

def guard_pin(raw): return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

def main():
    p=argparse.ArgumentParser()
    for name in ('runtime','build','support','evidence'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();request=json.loads(sys.stdin.buffer.read())
    assert set(request)<={'argv','agent_bytes','mode','close_stdin','trace','drop_before_consume'}
    assert type(request['mode']) is int and request['mode'] in (1,2)
    assert request['argv'] and all(type(x) is str for x in request['argv'])
    assert all(type(x) is int and 0<=x<=255 for x in request['agent_bytes'])
    raw=a.support.read_bytes();assert guard_pin(raw)['sha256']==SUPPORT
    support=ModuleType('spawn_driver_support');support.__file__=str(a.support)
    exec(compile(raw,str(a.support),'exec',dont_inherit=True),support.__dict__)
    guard=support.Guard();guard.capture(a.support);guard.capture(Path(__file__))
    path=a.runtime/'tests/hia_native/public_process_observation/preflight_native_support.py'
    raw=guard.capture(path);assert guard_pin(raw)['sha256']==PREFLIGHT
    preflight=support.module('spawn_driver_preflight',path,raw)
    scope,proof=preflight.loader(a.runtime,guard)
    build=json.loads(guard.capture(a.build/'RESULT.json'));assert build['status']=='PASS'
    library=Path(build['library']['path']);guard.capture(library,{k:build['library'][k] for k in ('bytes','sha256')})
    images=scope['load_images'](a.runtime,a.build/'native');assert set(images)=={'spawn'}
    image=images['spawn'];expected=build['construction']['components']['spawn']['image_identity']
    assert guard_pin(ctypes.string_at(image._address,image._size))==expected
    lib=ctypes.CDLL(str(library));calls={}
    signatures={'new':([PTR,U64,PTR,U64,U64,PTR,U64,ctypes.POINTER(PTR)],'runtime_pool_command_spawn_new_native'),
        'run':([PTR],'runtime_pool_command_spawn_run_native'),
        'result':([PTR,ctypes.POINTER(PTR),ctypes.POINTER(U64)],'runtime_pool_command_spawn_result_native'),
        'take':([PTR,ctypes.POINTER(PTR)],'runtime_pool_command_spawn_take_native'),
        'free':([PTR],'runtime_pool_command_spawn_free_native'),
        'consume':([PTR,ctypes.POINTER(Handoff)],'runtime_pool_std_spawn_consume_native'),
        'drop':([PTR],'runtime_pool_std_spawn_drop_native')}
    for key,(args,name) in signatures.items():
        fn=getattr(lib,name);fn.argtypes=args;fn.restype=U64;calls[key]=fn
    mapped_files(guard,image,expected)
    wire=b''.join(struct.pack('<Q',len(raw))+raw for raw in (s.encode('utf-8') for s in request['argv']))
    agent=bytes(request['agent_bytes']);argsbuf=ctypes.create_string_buffer(wire);agentbuf=ctypes.create_string_buffer(agent)
    owner=PTR();rc=calls['new'](image._address,request['mode'],argsbuf,len(wire),len(request['argv']),agentbuf,len(agent),ctypes.byref(owner))
    assert rc==0 and owner.value,('new',rc)
    if request.get('close_stdin'):os.close(0)
    baseline=census()
    if request.get('trace'):
        libc=ctypes.CDLL(None,use_errno=True);libc.ptrace.restype=ctypes.c_long
        assert libc.ptrace(0,0,0,0)==0
        os.kill(os.getpid(),signal.SIGSTOP)
    rc=calls['run'](owner);assert rc==128,('run',rc)
    out=PTR();extent=U64();assert calls['result'](owner,ctypes.byref(out),ctypes.byref(extent))==128 and extent.value==128
    raw=ctypes.string_at(out.value,128);words=struct.unpack('<16Q',raw)
    assert raw[:8]==b'HPCSR001' and words[1] in range(4) and words[7:9]==(0,0) and words[12:]==(0,0,0,0)
    assert calls['run'](owner)==128
    out2=PTR();n2=U64();assert calls['result'](owner,ctypes.byref(out2),ctypes.byref(n2))==128
    assert out2.value==out.value and n2.value==128 and ctypes.string_at(out2,128)==raw
    value={};transfer=PTR();transferred=[]
    if words[1]==0:
        pid=words[3];assert pid>0
        fds=[x-1 if x else -1 for x in words[4:7]]
        pipes=[None if fd<0 else [fd,fcntl.fcntl(fd,fcntl.F_GETFD),fcntl.fcntl(fd,fcntl.F_GETFL)] for fd in fds]
        assert calls['take'](owner,ctypes.byref(transfer))==0 and transfer.value
        again=PTR();assert calls['take'](owner,ctypes.byref(again))==INVALID and not again.value
        assert calls['run'](owner)==INVALID
        assert calls['free'](owner)==0;owner=PTR()
        if request.get('drop_before_consume'):
            assert calls['drop'](transfer)==0;transfer=PTR()
            status=reap(pid);stdout=[];stderr=[]
        else:
            h=Handoff();assert calls['consume'](transfer,ctypes.byref(h))==0
            assert (h.pid,h.stdin_fd,h.stdout_fd,h.stderr_fd)==(pid,*fds)
            assert not h.cached and not h.pidfd and list(h.reserved)==[0,0]
            second=Handoff();assert calls['consume'](transfer,ctypes.byref(second))==INVALID
            assert calls['drop'](transfer)==0;transfer=PTR()
            transferred=list(fds)
            for fd in fds:
                if fd>=0:fcntl.fcntl(fd,fcntl.F_GETFD)
            if fds[0]>=0:os.close(fds[0])
            stdout=readall(fds[1]) if fds[1]>=0 else []
            stderr=readall(fds[2]) if fds[2]>=0 else []
            status=reap(pid)
        value=dict(ok=True,pid=pid,pipes=pipes,drop_before_consume=bool(request.get('drop_before_consume')),
            status=status,stdout=stdout,stderr=stderr,cached_present=False,std_pidfd_present=False)
    else:
        assert calls['take'](owner,ctypes.byref(transfer))==INVALID and not transfer.value
        value=dict(ok=False,panic=words[1]==3,raw_errno=words[2] if words[1]==2 else None,
            nul=words[1]==1,panic_category=words[10],child_reaped=bool(words[11]))
        assert calls['free'](owner)==0;owner=PTR()
    assert census()==baseline,('fd census',baseline,census())
    mapped_files(guard,image,expected)
    for module in tuple(sys.modules.values()):
        filename=getattr(module,'__file__',None)
        if filename and Path(filename).is_file():guard.capture(Path(filename).resolve(strict=True))
    guard.recheck()
    evidence=dict(schema='hia.command-spawn.driver-evidence.v1',status='PASS',frame=raw.hex(),
        original_loader=proof,actual_HIA_image=expected,library=build['library'],
        fd_before=baseline,fd_after=census(),transferred_owned_fds=transferred,
        inputs=guard.identities(),all_inputs_terminal_reread=True)
    support.write(a.evidence,evidence)
    image.close()
    sys.stdout.write(json.dumps(value,sort_keys=True)+'\n')

if __name__=='__main__':main()
