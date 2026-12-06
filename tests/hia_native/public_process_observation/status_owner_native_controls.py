#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Separated private-ABI, live cancellation and real-clock status controls."""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import time

CALL,GROW,CANCELLED=0xfffffff0,0xffffffd0,0xfffffff7

def run(a,api,support,guard,commands,images,startup,carrier,native,clock_library,
        binary,worker,receipt,fixture,wire,base):
    rows=[]
    def evidence(label,**values):
        record=dict(label=label)
        for key,value in values.items():
            if isinstance(value,bytes):record[key]=commands.evidence("control-"+label+"."+key,value)
            else:record[key]=value
        rows.append(record);return record
    normal=dict(base,samples=[dict(raw='{"state":"succeeded"}',age="0")])
    request=wire(normal);packet=api.message(0,b'{"state":"succeeded"}')
    def configured(packets=None,clocks=None,pending=0):
        native.configure(packets or [packet],clocks or [(0,1,0),(0,1,0)],pending)
    def unobserve():api.bind(native.library,"status_owner_test_trace",[api.PTR],None)(None)
    def observe():api.bind(native.library,"status_owner_test_trace",[api.PTR],None)(ctypes.cast(native.callback,api.PTR))
    def retire():
        result=native.finish_case();observe();return result

    # Direct actual HIA entry: rejection before a capability is requested.
    call=ctypes.CFUNCTYPE(api.U64,api.PTR,api.U64,api.PTR,api.U64,api.PTR,api.U64)(images["owner"]._address)
    bad=[]
    for offset,value in ((0,0),(16,2**64-1),(24,2**64-1),(32,1),(40,1)):
        raw=bytearray(request);struct.pack_into("<Q",raw,offset,value);bad.append((f"request-{offset}-{value}",bytes(raw)))
    op=48+api.word(request,16);payload=op+64+api.word(request,op+16)+api.word(request,op+24)
    for offset,value in ((op,0),(op+8,1),(op+16,2**64-1),(op+24,0),(op+32,0),(op+40,1),
                         (op+48,1),(op+56,1),(payload,0),(payload+8,2),(payload+40,0),(payload+48,2**64-1)):
        raw=bytearray(request);struct.pack_into("<Q",raw,offset,value);bad.append((f"nested-{offset}-{value}",bytes(raw)))
    raw=bytearray(request);raw[payload+80]=0;bad.append(("payload-embedded-nul",bytes(raw)))
    bad.extend(("truncated-"+str(n),request[:n]) for n in (0,7,47,len(request)-1))
    for label,raw in bad:
        source=api.Buffer(len(raw),raw);out=api.Buffer(64);work=api.Buffer(4096,bytes(4096))
        code=call(source.address,len(raw),out.address,out.size,work.address,work.size)
        assert code==api.INVALID and source.read()==raw and out.read()==b"\xa5"*64
        assert work.read()==bytes(4096)
        evidence("hia-"+label,input=raw,output=out.read(),code=code,actual_owner_image=True)
    for capacity in (0,1,31):
        source=api.Buffer(len(request),request);out=api.Buffer(capacity);work=api.Buffer(4096,bytes(4096))
        code=call(source.address,len(request),out.address,capacity,work.address,work.size)
        assert code==api.SHORT and out.read()==b"\xa5"*capacity and work.read()==bytes(4096)
        evidence("hia-short-"+str(capacity),code=code,actual_owner_image=True)
    for capacity in (0,1023,4095):
        source=api.Buffer(len(request),request);out=api.Buffer(64);work=api.Buffer(capacity,bytes(capacity))
        code=call(source.address,len(request),out.address,out.size,work.address,capacity)
        assert code==GROW and out.read()[:8]==b"HGRWS002"
        assert struct.unpack_from("<3Q",out.read(),8)==(1,4096,0)
        evidence("hia-work-growth-"+str(capacity),code=code,output=out.read(),actual_owner_image=True)

    # Test-only forged pure image callbacks run on this ordinary poll thread.
    # No Python callback is ever passed to a raw helper worker.
    Callback=ctypes.CFUNCTYPE(api.U64,api.PTR,api.U64,api.PTR,api.U64,api.PTR,api.U64)
    def forged(label,slot,returned,body=b"",work_body=None,expected=None):
        called=[]
        def function(source,size,out,cap,work,workcap):
            called.append(dict(input=ctypes.string_at(source,size),output_capacity=cap,workspace_capacity=workcap))
            if len(body)<=cap and body:ctypes.memmove(out,body,len(body))
            if work_body is not None:
                assert len(work_body)<=workcap;ctypes.memmove(work,work_body,len(work_body))
            return returned
        callback=Callback(function);saved=native.im[slot];native.im[slot]=ctypes.cast(callback,api.PTR).value
        try:
            configured();unobserve();code,raw,_=native.invoke(request)
            assert code==(api.INVALID if expected is None else expected),(label,code)
            assert called and len(called)==1 and raw==b""
            stats=retire();assert stats[3]==0
            evidence(label,code=code,test_only_forged_image=True,slot=slot,returned_u64=returned,
                actual_calls=len(called),input=called[0]["input"],output=raw)
        finally:native.im[slot]=saved
    forged("owner-high32",0,(1<<32)|32)
    forged("child-high32",1,(1<<32)|48)
    forged("owner-wrong-return",0,31)
    for offset,value in ((0,0),(8,4),(16,1),(24,2**64-1)):
        raw=bytearray(api.message(0));struct.pack_into("<Q",raw,offset,value)
        forged("owner-reply-"+str(offset),0,32,bytes(raw))
    for offset,value in ((0,0),(8,0),(8,2),(16,12),(24,2),(32,2**64-1),(40,2**64-1),
                         (48,2**64-1),(56,2**64-1),(64,1),(72,1),(80,1),(88,1),(96,1),(104,1)):
        workspace=bytearray(1024);workspace[256:264]=b"PJSTA001"
        struct.pack_into("<13Q",workspace,264,1,0,0,512,8,520,176,0,0,0,0,0,0)
        workspace[512:520]=b"PJSTCQ01";struct.pack_into("<Q",workspace,256+offset,value)
        forged("action-"+str(offset)+"-"+str(value),0,CALL,work_body=bytes(workspace))
    for kind,need in ((0,4096),(1,1024),(2,64),(3,0)):
        forged("grow-"+str(kind),0,GROW,b"HGRWS002"+api.words(kind,need,0),expected=api.RESOURCE)

    # Real status HIA rejects bad completed snapshot descriptors. The endpoint
    # is explicitly test-only; every preceding poll helper is actual execution.
    malformed=[("high-return",packet,(1<<32)|32),
        ("wrong-magic",b"BAD_____"+packet[8:],32),
        ("empty-success",api.message(0),32),("empty-error",api.message(1),32),
        ("unknown-status",api.message(2,b"x"),32),("nonempty-detach",api.message(3,b"x"),32)]
    for offset,value in ((16,1),(24,2**64-1)):
        raw=bytearray(packet);struct.pack_into("<Q",raw,offset,value);malformed.append(("field-"+str(offset),bytes(raw),32))
    for label,raw,returned in malformed:
        configured([raw]);native.samples[0].code=returned
        # The endpoint owns a copy of this array, so replace its samples after
        # setting the forged descriptor and before its first start.
        assert native.op(ctypes.addressof(native.samples),len(native.samples))
        unobserve()
        code,result,_=native.invoke(request);assert code==api.INVALID and not result,(label,code,result)
        stats=retire();assert stats[3]==stats[6]==1
        evidence("operation-"+label,code=code,private_endpoint=True,reply=raw,returned_u64=returned,operation_counts=stats)
    configured([api.message(3)]);code,result,_=native.invoke(request)
    assert code==32 and result==api.message(3)
    evidence("operation-detach",reply=result,operation_counts=retire())

    # Exact raw clock error/errno/zero-prefix transport, plus actual syscall.
    clock=api.bind(native.library,"status_owner_api_clock",[api.PTR,api.U64,api.PTR,api.U64])
    real_clock=api.bind(clock_library,"status_owner_api_clock",[api.PTR,api.U64,api.PTR,api.U64])
    source=api.Buffer(8,b"PJONC001")
    for returned in (-1,-4095,-4096,1):
        memory=(ctypes.c_int64*3)(returned,999,888)
        assert native.clock(ctypes.addressof(memory),1)==0
        output=api.Buffer(40);code=clock(source.address,8,output.address,40);raw=output.read()
        if -4095<=returned<0:
            assert code==40 and raw==b"PJONCT01"+api.words(1,-returned,0,0)
        else:assert code==api.INVALID and raw==b"\xa5"*40
        evidence("clock-raw-"+str(returned),code=code,output=raw,test_only_syscall_sample=True)
    for capacity in (0,39):
        output=api.Buffer(capacity);code=real_clock(source.address,8,output.address,capacity)
        assert code==api.SHORT and output.read()==b"\xa5"*capacity
        evidence("clock-real-short-"+str(capacity),code=code,output=output.read())
    for index in range(2):
        output=api.Buffer(40);before=time.monotonic_ns();code=real_clock(source.address,8,output.address,40);after=time.monotonic_ns()
        raw=output.read();assert code==40 and raw[:8]==b"PJONCT01" and api.word(raw,8)==api.word(raw,16)==0
        now=api.word(raw,24)*1_000_000_000+api.word(raw,32)
        assert before<=now<=after
        evidence("clock-real-"+str(index),code=code,output=raw,before_ns=before,after_ns=after)
    for label,clock_row,expected in (("errno",(-5,0,0),api.FAULT),
        ("negative-second",(0,-1,0),api.INVALID),("nanosecond-overflow",(0,1,1_000_000_000),api.INVALID)):
        configured(clocks=[clock_row]);unobserve();code,raw,_=native.invoke(request)
        assert code==expected and raw==b"",(label,code)
        evidence("owner-clock-"+label,code=code,operation_counts=retire())

    def word_at(address,offset):return struct.unpack("<Q",ctypes.string_at(address+offset,8))[0]
    def start_pending(kind,pending=1_000_000_000):
        row=dict(normal,wait=1) if kind==10 else normal
        packets=[api.message(0,b'{"state":"running"}'),packet] if kind==10 else [packet]
        clocks=[(0,1,0),(0,1,900_000_000),(0,1,900_000_000)] if kind==10 else [(0,1,0),(0,1,0)]
        configured(packets,clocks,pending if kind==4 else 0)
        request_=wire(row);buf=api.Buffer(len(request_),request_)
        assert native.start(native.owner,buf.address,len(request_))==0
        assert native.start(native.owner,buf.address,len(request_))==api.INVALID
        assert native.reset(native.owner)==native.free(native.owner)==api.INVALID
        until=time.monotonic()+5
        while True:
            view=api.View();code=native.poll(native.owner,ctypes.byref(view))
            assert not native.callback_errors,native.callback_errors
            assert code==api.WAIT and not view.bytes and not view.extent
            if word_at(native.owner,376)==1 and word_at(native.owner,128)==kind:break
            assert time.monotonic()<until;time.sleep(.0005)
        return request_
    # Retained operation input is bound by full bytes, sequence and child id.
    for label in ("input-byte","sequence","child","extent"):
        request_=start_pending(4);workspace=word_at(native.owner,208);action=workspace+256
        if label=="input-byte":
            address=workspace+word_at(action,32);original_byte=ctypes.string_at(address,1)
            ctypes.memmove(address,bytes([original_byte[0]^1]),1)
        else:
            offset={"sequence":8,"child":16,"extent":40}[label]
            value=word_at(action,offset);ctypes.memmove(action+offset,api.words(value+1),8)
        view=api.View();code=native.poll(native.owner,ctypes.byref(view))
        assert code==api.INVALID and view.extent==0,(label,code)
        stats=retire();assert stats[3]==stats[5]==stats[6]==1
        evidence("pending-bound-"+label,code=code,request=request_,operation_counts=stats)
    for kind in (4,10):
        request_=start_pending(kind)
        maps=[]
        for offset in (168,200,232,264,296):
            start_,data,mapped,capacity=struct.unpack("<4Q",ctypes.string_at(native.owner+offset,32))
            assert start_ and start_+4096==data and mapped>=capacity+8192
            mappings=Path("/proc/self/maps").read_text().splitlines()
            def permissions(address):
                found=[line.split()[1] for line in mappings if int(line.split("-",1)[0],16)<=address<int(line.split()[0].split("-")[1],16)]
                assert len(found)==1;return found[0]
            assert permissions(start_).startswith("---") and permissions(data).startswith("rw-")
            assert permissions(start_+mapped-4096).startswith("---")
            maps.append(dict(start=start_,data=data,mapped=mapped,capacity=capacity))
        assert native.drop(native.owner)==0
        view=api.View();assert native.poll(native.owner,ctypes.byref(view))==CANCELLED and not view.extent
        assert word_at(native.owner,384)==word_at(native.owner,392)==word_at(native.owner,400)==0
        stats=retire()
        if kind==4:assert stats[3]==stats[5]==stats[6]==1
        else:assert stats[3]==stats[6]==1 and stats[5]==0
        evidence("cancel-pending-"+str(kind),request=request_,operation_counts=stats,guarded_maps=maps,
                 actual_pending_kind=kind,independent_worker_join_not_claimed=True)
    configured();buf=api.Buffer(len(request),request)
    assert native.start(native.owner,buf.address,len(request))==0 and native.drop(native.owner)==0
    assert native.events==[];evidence("cancel-before-first-poll",operation_counts=retire())

    # Actual CLOCK_MONOTONIC: the original fixed 100 ms timer really elapses.
    real=api.Native(clock_library,images,native.cell)
    try:
        row=dict(normal,wait=1,samples=[dict(raw='{"state":"running"}',age="0"),dict(raw='{"state":"succeeded"}',age="0")])
        real.configure([api.message(0,b'{"state":"running"}'),packet],[])
        code,raw,waits=real.invoke(wire(row))
        assert code==32 and raw==packet
        before=next(x["observed_monotonic_ns"] for x in real.evidence if x["trace"]["phase"]==19 and api.word(x["output"],8)==4)
        after=next(x["observed_monotonic_ns"] for x in real.evidence if x["trace"]["child"]==10)
        assert after-before>=100_000_000
        evidence("real-100ms-timer",output=raw,elapsed_ns=after-before,pending_polls=waits,
                 operation_counts=real.finish_case(),actual_monotonic_syscall=True)
    finally:real.close()

    # A deterministic sleeping ELF is a test-only helper process, installed and
    # sealed normally. It proves drop reaches a real child while it is running;
    # it is not offered as a replacement worker classifier.
    slow_source=a.output/"sleeping-helper-control.S"
    slow_source.write_text(".text\n.global _start\n_start:\n sub $16,%rsp\n movq $2,(%rsp)\n movq $0,8(%rsp)\n mov %rsp,%rdi\n xor %esi,%esi\n mov $35,%eax\n syscall\n xor %edi,%edi\n mov $60,%eax\n syscall\n.section .note.GNU-stack,\"\",@progbits\n")
    guard.capture(slow_source);slow_elf=a.output/"sleeping-helper-control.elf"
    cc=Path(shutil.which("cc")).resolve(strict=True)
    commands.run("build-sleeping-helper-control",[cc,"-nostdlib","-static","-no-pie","-Wl,-e,_start",slow_source,"-o",slow_elf],timeout=30)
    slow=guard.capture(slow_elf)
    def children():
        result=set()
        for path in Path("/proc/self/task").glob("*/children"):
            try:result.update(map(int,path.read_text().split()))
            except FileNotFoundError:pass
        return result
    def fixture_run(label,version,helper,action):
        root=a.output/"fixtures"/label;files=startup.make_release(root,carrier.names,carrier.catalog,fixture,version)
        if version>=2:
            (root/carrier.names[11]).write_bytes(helper);files[carrier.names[11]]=support.pin(helper)["sha256"]
        if version>=4:
            (root/carrier.names[13]).write_bytes(receipt);files[carrier.names[13]]=support.pin(receipt)["sha256"]
        manifest=root/carrier.names[0];pin=startup.write_manifest(manifest,files,version);guard.tree(root)
        cell=api.PTR();installed,result,events=carrier.invoke(manifest,pin,cell);assert installed
        candidate=api.Native(native.library,images,cell)
        try:return action(candidate,manifest,pin,installed)
        finally:candidate.close();carrier.retire(installed,cell);guard.tree(root)
    def cancel_helper(candidate,manifest,pin,installed):
        before=children();candidate.configure([packet],[(0,1,0),(0,1,0)])
        raw=api.Buffer(len(request),request);assert candidate.start(candidate.owner,raw.address,len(request))==0
        until=time.monotonic()+3;child_set=set()
        while True:
            view=api.View();code=candidate.poll(candidate.owner,ctypes.byref(view))
            assert code==api.WAIT
            child_set=children()-before
            if len(child_set)==1 and word_at(candidate.owner,128)==8:
                try:executing=os.readlink(f"/proc/{next(iter(child_set))}/exe")
                except FileNotFoundError:executing=""
                if executing.startswith("/memfd:"):break
            assert time.monotonic()<until;time.sleep(.0005)
        assert len(child_set)==1
        pid=next(iter(child_set));physical=dict(pid=pid,stat=Path(f"/proc/{pid}/stat").read_text(),exe=os.readlink(f"/proc/{pid}/exe"))
        snapshot=api.Snapshot();assert candidate.snapshot(candidate.registry,ctypes.byref(snapshot))==0 and snapshot.active==1
        assert candidate.drop(candidate.owner)==0
        assert word_at(candidate.owner,384)==0 and word_at(candidate.owner,400)==0
        stats=candidate.finish_case();assert stats[3]==0
        until=time.monotonic()+3
        while True:
            assert candidate.snapshot(candidate.registry,ctypes.byref(snapshot))==0
            if not snapshot.active:break
            assert time.monotonic()<until;time.sleep(.001)
        assert not snapshot.uncertain and not (children()-before)
        evidence("cancel-real-helper-child",physical_child=physical,operation_counts=stats,
            actual_active_before_drop=True,actual_registry_drained=True,drop_did_not_claim_join=True,
            test_only_sleeping_elf=support.pin(slow))
    fixture_run("cancel-real-helper-child",26,slow,cancel_helper)

    # Same real original installer/OnceLocks for older installed releases. The
    # original full loop decides success/admission errors, including repeats.
    for version in (1,2,3,4,5,25):
        def compare_version(candidate,manifest,pin,installed):
            original=api.Original(binary,manifest,pin,commands,guard,support,"installed-v"+str(version))
            comparisons=[]
            try:
                for index in range(2):
                    expected,old=original.invoke(normal)
                    candidate.configure([packet],[(0,1,0),(0,1,0)])
                    code,raw,_=candidate.invoke(request)
                    actual={"value":raw[32:].decode()} if code==32 and api.word(raw,8)==0 else {"error":raw[32:].decode()}
                    assert code==32 and actual==expected["public"] and candidate.events==expected["events"],(version,actual,expected)
                    comparisons.append(dict(original=old,result=actual,events=candidate.events,operation_counts=candidate.finish_case()))
                process=original.close();original=None
                evidence("installed-version-"+str(version),comparisons=comparisons,original_process=process,
                         actual_original_and_native_installed_cell=True)
            finally:
                if original is not None:original.close()
        fixture_run("installed-version-"+str(version),version,worker,compare_version)
    observe()
    return rows
