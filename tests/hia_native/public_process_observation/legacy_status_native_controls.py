#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Additional raw ABI, retained lifecycle and real clock/FD controls.

Forged image callbacks and actor responses are exclusively test inputs. Actual
production images/capabilities run unless the individual row marks a callback.
"""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import struct
import time

CALL,GROW=0xfffffff0,0xffffffd0

def run(a,api,support,guard,commands,images,library,libraries,anchor,frames,base):
    rows=[]
    def record(label,**fields):
        out=dict(label=label)
        for key,value in fields.items():out[key]=commands.evidence("control-"+label+"."+key,value) if isinstance(value,bytes) else value
        rows.append(out)
    normal=dict(base,case="raw-controls",samples=[dict(raw='{"state":"succeeded"}',age="0")])
    request=frames.make(normal,public=False);public=frames.make(normal,public=True)
    call=ctypes.CFUNCTYPE(api.U64,api.PTR,api.U64,api.PTR,api.U64,api.PTR,api.U64)(images["status"]["owner"]._address)
    malformed=[]
    for raw,label in ((request,"private"),(public,"public")):
        for size in (0,7,47,len(raw)-1):malformed.append((label+"-truncated-"+str(size),raw[:size]))
    for offset,value in ((0,0),(16,(1<<64)-1),(24,1),(32,1),(40,1)):
        raw=bytearray(request);struct.pack_into("<Q",raw,offset,value);malformed.append(("private-field-"+str(offset),bytes(raw)))
    for offset,value in ((0,0),(8,1),(16,1),(24,(1<<64)-1),(32,1),(40,0),(48,1),(56,1)):
        raw=bytearray(public);struct.pack_into("<Q",raw,offset,value);malformed.append(("public-field-"+str(offset),bytes(raw)))
    key_at=48
    raw=bytearray(request);raw[key_at]^=1;malformed.append(("private-key-must-match-record",bytes(raw)))
    for label,raw in malformed:
        source=api.Buffer(len(raw),raw);out=api.Buffer(64);work=api.Buffer(4096,bytes(4096))
        code=call(source.address,len(raw),out.address,out.size,work.address,work.size)
        assert code==api.INVALID and source.read()==raw and out.read()==b"\xa5"*64,(label,code)
        record(label,input=raw,output=out.read(),code=code,actual_owner=True)
    for size in (0,1,31):
        source=api.Buffer(len(request),request);out=api.Buffer(size);work=api.Buffer(4096,bytes(4096))
        code=call(source.address,len(request),out.address,size,work.address,work.size)
        assert code==api.SHORT and out.read()==b"\xa5"*size and work.read()==bytes(4096)
        record("short-"+str(size),code=code,output=out.read())
    for size in (0,1023,4095):
        source=api.Buffer(len(request),request);out=api.Buffer(64);work=api.Buffer(size,bytes(size))
        code=call(source.address,len(request),out.address,out.size,work.address,size)
        assert code==GROW and out.read()[:32]==b"HGRWS002"+api.words(1,4096,0)
        record("work-growth-"+str(size),code=code,output=out.read())
    native=api.Native(library,images,api.PTR(),{},anchor.address)
    def configured(row=normal,clocks=(),pending=0):native.configure(row,list(clocks),pending)
    def unobserve():native.trace_callback(None)
    def restore():native.trace_callback(ctypes.cast(native.callback,api.PTR))
    try:
        Callback=ctypes.CFUNCTYPE(api.U64,api.PTR,api.U64,api.PTR,api.U64,api.PTR,api.U64)
        for slot,returned in ((0,(1<<32)|32),(0,31),(1,(1<<32)|48)):
            seen=[]
            def forged(s,n,o,cap,w,wcap):seen.append(n);return returned
            fn=Callback(forged);saved=native.im[slot];native.im[slot]=ctypes.cast(fn,api.PTR).value
            try:
                configured();unobserve();code,raw,_=native.invoke(request)
                assert code==api.INVALID and not raw and len(seen)==1
                native.finish_case();restore();record("full-u64-"+str(slot)+"-"+str(returned),code=code,test_only_forged_image=True)
            finally:native.im[slot]=saved
        def at(pointer,offset):return struct.unpack("<Q",ctypes.string_at(pointer+offset,8))[0]
        def pending(kind=4):
            row=normal if kind==4 else dict(normal,route=4,mode="isolated",wait=1,
                samples=[dict(raw='{"state":"running"}',age="0"),dict(raw='{"state":"succeeded"}',age="100000000")])
            clocks=[] if kind==4 else [(0,1,0),(0,1,0),(0,1,0)]
            configured(row,clocks,1_000_000_000 if kind==4 else 0)
            wire=frames.make(row);source=api.Buffer(len(wire),wire)
            assert native.start(native.owner,source.address,len(wire))==0
            assert native.start(native.owner,source.address,len(wire))==api.INVALID
            assert native.reset(native.owner)==native.free(native.owner)==api.INVALID
            until=time.monotonic()+5
            while True:
                view=api.View();code=native.poll(native.owner,ctypes.byref(view))
                assert code==api.WAIT and not view.extent and not view.bytes and not native.callback_errors
                if at(native.owner,376)==1 and at(native.owner,128)==kind:break
                assert time.monotonic()<until;time.sleep(.0005)
            return wire
        for label in ("input-byte","sequence","child","extent"):
            wire=pending();workspace=at(native.owner,208);action=workspace+256
            if label=="input-byte":
                pointer=workspace+at(action,32);byte=ctypes.string_at(pointer,1);ctypes.memmove(pointer,bytes([byte[0]^1]),1)
            else:
                offset={"sequence":8,"child":16,"extent":40}[label];ctypes.memmove(action+offset,api.words(at(action,offset)+1),8)
            view=api.View();code=native.poll(native.owner,ctypes.byref(view))
            assert code==api.INVALID and not view.extent
            stats=native.finish_case();assert stats[2]==stats[4]==stats[5]==1
            record("pending-bound-"+label,code=code,request=wire,transport_counts=stats)
        for kind in (4,10):
            wire=pending(kind);maps=[]
            for offset in (168,200,232,264,296):
                begin,data,mapped,capacity=struct.unpack("<4Q",ctypes.string_at(native.owner+offset,32))
                assert begin and begin+4096==data and mapped>=capacity+8192
                mappings=Path("/proc/self/maps").read_text().splitlines()
                def permissions(pointer):
                    hits=[line.split()[1] for line in mappings if int(line.split("-",1)[0],16)<=pointer<int(line.split()[0].split("-")[1],16)]
                    assert len(hits)==1;return hits[0]
                assert permissions(begin).startswith("---") and permissions(data).startswith("rw-") and permissions(begin+mapped-4096).startswith("---")
                maps.append(dict(start=begin,data=data,mapped=mapped,capacity=capacity))
            assert native.drop(native.owner)==0
            view=api.View();assert native.poll(native.owner,ctypes.byref(view))==api.CANCELLED and not view.extent
            stats=native.finish_case();record("cancel-pending-"+str(kind),request=wire,maps=maps,transport_counts=stats,
                retained_workers_not_claimed_joined=True)
        configured();source=api.Buffer(len(request),request)
        assert native.start(native.owner,source.address,len(request))==0 and native.drop(native.owner)==0 and native.events==[]
        record("cancel-before-first-poll",transport_counts=native.finish_case())
        controlled=api.bind(library,"legacy_status_api_clock",[api.PTR,api.U64,api.PTR,api.U64])
        real_library=ctypes.CDLL(str(libraries["clock"]))
        real_clock=api.bind(real_library,"legacy_status_api_clock",[api.PTR,api.U64,api.PTR,api.U64])
        source=api.Buffer(8,b"PJONC001")
        for returned in (-1,-4095,-4096,1):
            memory=(ctypes.c_int64*3)(returned,999,888);assert native.clock(ctypes.addressof(memory),1)==0
            out=api.Buffer(40);code=controlled(source.address,8,out.address,out.size)
            if -4095<=returned<0:assert code==40 and out.read()==b"PJONCT01"+api.words(1,-returned,0,0)
            else:assert code==api.INVALID and out.read()==b"\xa5"*40
            record("clock-raw-"+str(returned),code=code,output=out.read(),test_only_syscall_sample=True)
        for size in (0,39):
            out=api.Buffer(size);code=real_clock(source.address,8,out.address,size)
            assert code==api.SHORT and out.read()==b"\xa5"*size;record("clock-short-"+str(size),code=code)
        for index in range(2):
            out=api.Buffer(40);before=time.monotonic_ns();code=real_clock(source.address,8,out.address,40);after=time.monotonic_ns()
            raw=out.read();assert code==40 and raw[:8]==b"PJONCT01" and api.word(raw,8)==api.word(raw,16)==0
            value=api.word(raw,24)*1_000_000_000+api.word(raw,32);assert before<=value<=after
            record("actual-clock-"+str(index),code=code,output=raw,before_ns=before,after_ns=after)
    finally:native.close()
    real=api.Native(real_library,images,api.PTR(),{},anchor.address)
    try:
        row=dict(normal,route=4,mode="isolated",wait=1,samples=[dict(raw='{"state":"running"}',age="0"),dict(raw='{"state":"succeeded"}',age="0")])
        real.configure(row,[]);code,raw,waits=real.invoke(frames.make(row))
        assert code==32 and raw==api.message(0,b'{"state":"succeeded"}')
        before=next(x["observed_monotonic_ns"] for x in real.evidence if x["trace"]["phase"]==18 and x["trace"]["child"]==2 and api.word(x["output"],8)==4)
        after=next(x["observed_monotonic_ns"] for x in real.evidence if x["trace"]["child"]==10)
        assert after-before>=100_000_000
        record("actual-100ms-system-retry",elapsed_ns=after-before,pending_polls=waits,output=raw,counts=real.finish_case())
    finally:real.close()
    # Integrate the already qualified descriptor-zero admission with an actual
    # helper run. The fork isolates fd 0 without changing this caller's stdin.
    worker=guard.capture(a.worker);key=b"HIA_LOCAL_MCP_JOB_POLL_IMAGE";digest=b"HIA_LOCAL_MCP_JOB_POLL_SHA256"
    row=dict(normal,route=4,mode="isolated");wire=frames.make(row)
    read_fd,write_fd=os.pipe();pid=os.fork()
    if pid==0:
        try:
            os.close(read_fd);os.close(0)
            cap=api.Native(library,images,api.PTR(),{key:os.fsencode(a.worker),digest:hashlib.sha256(worker).hexdigest().encode()},anchor.address)
            cap.configure(row,[(0,1,0),(0,1,0)])
            code,raw,_=cap.invoke(wire)
            fds=[api.word(item["output"],48) for item in cap.evidence if item["trace"]["child"]==1 and len(item["output"])==128]
            assert 0 in fds and code==32 and raw==api.message(0,b'{"state":"succeeded"}')
            counts=cap.finish_case();cap.close()
            data=json.dumps(dict(status="PASS",fds=fds,counts=counts)).encode()
            os.write(write_fd,data);os.close(write_fd);os._exit(0)
        except BaseException:
            import traceback
            os.write(write_fd,traceback.format_exc().encode());os._exit(1)
    os.close(write_fd)
    reaped=False
    try:
        ready,_,_=select.select([read_fd],[],[],5);assert ready,"fd-zero child timed out"
        raw=os.read(read_fd,65536);got,status=os.waitpid(pid,0);reaped=got==pid
        assert reaped and status==0,raw
        record("actual-env-poll-FD-zero-helper-run",result=raw,original_helper_limits_preserved=True)
    finally:
        os.close(read_fd)
        if not reaped:
            try:os.kill(pid,signal.SIGKILL)
            except ProcessLookupError:pass
            os.waitpid(pid,0)
    return rows
