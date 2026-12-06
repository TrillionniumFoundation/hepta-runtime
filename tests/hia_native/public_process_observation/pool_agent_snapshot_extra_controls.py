#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Additional real lookup lifecycle and explicitly interposed syscall domains."""
import ctypes
import fcntl
import json
import os
from pathlib import Path
import shlex
import shutil
import socket
import stat
import struct
import time

NEG = lambda value: ((1 << 64) - value)
WORD = lambda value: struct.pack("<Q", value)

def descriptors():
    result = {}
    for name in os.listdir("/proc/self/fd"):
        fd = int(name)
        try:
            st = os.fstat(fd)
            target = os.readlink("/proc/self/fd/" + name)
        except FileNotFoundError: continue
        except OSError as error:
            if error.errno == 9: continue
            raise
        result[fd] = dict(dev=st.st_dev, ino=st.st_ino, mode=st.st_mode, target=target)
    return result

def save(a, support, guard, name, row):
    path = a.output / "extra-cases" / (name + ".json")
    support.write(path, row); guard.capture(path)
    return dict(name=name, report=str(path), identity=support.pin(guard.capture(path)))

def await_server_row(server, count):
    deadline=time.monotonic()+60
    while len(server.rows)<count:
        assert not server.errors and time.monotonic()<deadline,(count,server.rows,server.errors)
        time.sleep(0.0002)
    assert len(server.rows)==count,(count,server.rows)

def mutations(a, support, guard, original, natives, fixture_root):
    rows = []; trees = {}
    body = identity_body([(b"real-key", b"comment")])
    for ordinal, name in enumerate(("socket-mode-change", "socket-unlink", "parent-mode-change", "socket-to-file", "malformed-before-change")):
        expected = None; observations = []
        for domain in ("original", "production", "observed"):
            folder = fixture_root / ("m" + str(ordinal) + domain); folder.mkdir(mode=0o700)
            path = folder / "agent"
            def mutation(p):
                if name == "socket-mode-change": os.chmod(p, 0o666)
                elif name == "parent-mode-change": os.chmod(p.parent, 0o755)
                elif name == "socket-to-file": p.unlink(); p.write_bytes(b"ordinary file")
                else: p.unlink()
            response = bytes([0]) + body[1:] if name == "malformed-before-change" else body
            server = AgentServer(path, response, mutation=mutation)
            try:
                deadline = time.monotonic_ns() + 5_000_000_000
                if domain == "original":
                    value = original.call(dict(operation="lookup", path=str(path), deadline_low=deadline, deadline_high=0))
                    expected = value; transport = None
                else:
                    value, transport = natives[domain].call(packet(path, deadline))
                    assert value == expected, (name, domain, expected, value)
                assert not value["ok"] and not value["typed_deadline"]
            finally: server.close()
            assert len(server.rows) == 1 and server.rows[0]["request"] == "000000010b" and server.rows[0]["mutation"] == "performed"
            observations.append(dict(domain=domain, path=str(path), result=value, transport=transport, server=server.rows))
            trees[str(folder)] = frozen_tree(folder)
        rows.append(save(a,support,guard,name,dict(physical_separate_equivalent_fixtures=True, observations=observations)))
    folder=fixture_root/"not-listening";folder.mkdir(mode=0o700);path=folder/"agent"
    held=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);held.bind(str(path))
    observations=[]
    try:
        expected=original.call(dict(operation="lookup",path=str(path),deadline_low=0,deadline_high=0))
        assert not expected["ok"] and not expected["typed_deadline"] and expected["errno"]==111,expected
        observations.append(dict(domain="original",result=expected))
        for domain,native in natives.items():
            value,transport=native.call(packet(path,0));assert value==expected,(domain,value,expected)
            observations.append(dict(domain=domain,result=value,transport=transport))
    finally:held.close()
    trees[str(folder)]=frozen_tree(folder)
    rows.append(save(a,support,guard,"expired-connect-error-wins",dict(observations=observations)))
    return rows,trees

def lifecycle(a,support,guard,original,natives,fixture_root):
    rows=[];trees={};body=identity_body([(b"key",b"comment")])
    folder=fixture_root/"original-drop";folder.mkdir(mode=0o700);path=folder/"agent"
    server=AgentServer(path,body,linger=0.2)
    try:
        deadline=time.monotonic_ns()+5_000_000_000
        value=original.call(dict(operation="drop",path=str(path),deadline_low=deadline,deadline_high=0))
        assert value["ok"] and value["value"]["dropped"] and value["value"]["fds_before"]==value["value"]["fds_after"],value
    finally:server.close()
    rows.append(save(a,support,guard,"original-pending-Drop",dict(result=value,server=server.rows)))
    trees[str(folder)]=frozen_tree(folder)
    for domain,native in natives.items():
        before=descriptors()
        rc,request=native.begin(packet("/not-polled",time.monotonic_ns()+5_000_000_000))
        assert rc==0 and request.value and native.free(request)==0
        assert descriptors()==before
        rows.append(save(a,support,guard,domain+"-drop-before-poll",dict(before=before,after=descriptors(),no_effects_expected=True)))
        folder=fixture_root/(domain+"-drop");folder.mkdir(mode=0o700);path=folder/"agent"
        before=descriptors();server=AgentServer(path,body,linger=0.2);request=None
        try:
            deadline=time.monotonic_ns()+5_000_000_000
            rc,request=native.begin(packet(path,deadline));assert rc==0 and request.value
            code=native.poll(request);assert code==WAIT,code
            pointer=ctypes.c_void_p(1);extent=ctypes.c_uint64(1)
            assert native.result(request,ctypes.byref(pointer),ctypes.byref(extent))==INVALID and not pointer.value and extent.value==0
            during=descriptors();assert len(during)>len(before)
            assert native.free(request)==0;request=None
        finally:
            if request:assert native.free(request)==0
            server.close()
        after=descriptors();assert after==before,(domain,before,after)
        rows.append(save(a,support,guard,domain+"-pending-Drop",dict(before=before,during=during,after=after,server=server.rows,return_value=code)))
        trees[str(folder)]=frozen_tree(folder)
    return rows,trees

def make_interposer(a,support,guard):
    build=a.output/"test-interposer";build.mkdir()
    commands=support.Commands(build,guard)
    source=a.extra.parent/"pool_agent_original_interpose.c";guard.capture(source)
    tools={name:Path(shutil.which(name)).resolve(strict=True) for name in ("cc","as","ld","nm")}
    for name,path in tools.items():
        guard.capture(path);commands.run("version-"+name,[path,"--version"],timeout=30)
    for name in ("cc1","collect2"):
        selected=commands.run("actual-"+name,[tools["cc"],"-print-prog-name="+name],timeout=30).decode().strip()
        guard.capture(Path(selected).resolve(strict=True))
    dependencies=commands.run("headers",[tools["cc"],"-std=c11","-M","-MT","hia_test",source],timeout=30).decode().replace("\\\n"," ")
    assert dependencies.startswith("hia_test:")
    for name in shlex.split(dependencies.split(":",1)[1]):guard.capture(Path(name).resolve(strict=True))
    library=build/"original-agent-faults.so"
    commands.run("compile",[tools["cc"],"-std=c11","-O2","-fPIC","-shared","-Wall","-Wextra","-Werror",
        "-Wl,-z,noexecstack",source,"-o",library,"-ldl"],timeout=60)
    guard.capture(library)
    prior=json.loads(guard.capture(a.original_build/"RESULT.json"));binary=Path(prior["binary"]["path"])
    symbols=commands.run("original-dynamic-symbols",[tools["nm"],"-D",binary],timeout=30).decode()
    for name in ("socket","connect","getsockopt","send","recv"):
        assert any(line.split()[-1].split("@")[0]==name for line in symbols.splitlines() if line.split()),name
    assert "fstatat" in symbols
    support.write(build/"COMMANDS.json",commands.rows);assert json.loads(guard.capture(build/"COMMANDS.json"))==commands.rows
    guard.tree(build)
    return library,binary

def fault_callback(name):
    state=dict(fired=0,stamps=0,events=[])
    @CALLBACK
    def callback(context,stage,action,work,capacity):
        fields=struct.unpack("<16Q",ctypes.string_at(action,128))
        kind=fields[2]
        if stage==0:state["events"].append(dict(sequence=fields[1],action=kind,source=fields[6],length=fields[7],destination=fields[8],capacity=fields[9]))
        if state["fired"]:return 0
        value=None;extent=0;skip=False
        before={"socket-emfile":(3,24),"connect-eintr":(4,4),"connect-eagain":(4,11),"connect-refused":(4,111),
            "take-error-eio":(6,5),"peer-failed":(7,5),"write-eintr":(8,4),"write-epipe":(8,32),
            "read-eintr":(9,4),"read-timed-out":(9,110)}
        if stage==0 and name in before and kind==before[name][0]:value=NEG(before[name][1]);skip=True
        elif stage==0 and ((name=="write-zero" and kind==8) or (name=="read-zero" and kind==9)):value=0;skip=True
        elif stage==0 and name=="body-read-eintr" and kind==9 and fields[8]>=32768:value=NEG(4);skip=True
        elif stage==1 and name=="connect-in-progress" and kind==4:
            assert fields[10]==0;value=NEG(115)
        elif stage==1 and name=="take-error-value" and kind==6:
            assert fields[10]==0 and fields[11]==4
            ctypes.memmove(work+fields[8],WORD(111),8);value=0;extent=4
        elif stage==1 and name=="peer-short" and kind==7:value=0;extent=8
        elif stage==1 and name in ("peer-foreign","peer-negative-pid") and kind==7:
            assert fields[10]==0 and fields[11]==12
            offset=4 if name=="peer-foreign" else 0
            changed=os.geteuid()+1 if name=="peer-foreign" else 0xffffffff
            ctypes.memmove(work+fields[8]+offset,struct.pack("<I",changed),4);value=0;extent=12
        elif stage==0 and name in ("post-stamp-delay","pre-stamp-delay") and kind==2:
            state["stamps"]+=1
            if state["stamps"]==(2 if name=="post-stamp-delay" else 1):
                state["fired"]+=1;time.sleep(0.06)
            return 0
        if value is not None:
            ctypes.memmove(work+256+80,WORD(value)+WORD(extent),16)
            state["fired"]+=1
            return int(skip)
        return 0
    return callback,state

def fault_controls(a,support,guard,natives,fixture_root,library,binary):
    rows=[];trees={};body=identity_body([(b"key",b"comment")])
    names=("socket-emfile","connect-eintr","connect-eagain","connect-refused","connect-in-progress",
        "take-error-eio","take-error-value","peer-failed","peer-short","peer-foreign","peer-negative-pid",
        "write-eintr","write-epipe","write-zero","read-eintr","read-timed-out","read-zero","body-read-eintr",
        "post-stamp-delay","pre-stamp-delay")
    for ordinal,name in enumerate(names):
        folder=fixture_root/("x"+str(ordinal));folder.mkdir(mode=0o700);path=folder/"agent"
        server=None
        if name=="pre-stamp-delay":path.write_bytes(b"not a socket")
        else:server=AgentServer(path,body)
        log=a.output/"extra-cases"/(name+".interpose.log")
        transport=a.output/"extra-cases"/(name+"-original")
        original=Original(transport,binary,guard,support,dict(LD_PRELOAD=str(library),
            HIA_POOL_AGENT_TEST_FAULT=name,HIA_POOL_AGENT_TEST_LOG=str(log)))
        callback,state=fault_callback(name)
        try:
            deadline=time.monotonic_ns()+(40_000_000 if name=="post-stamp-delay" else 5_000_000_000)
            if name=="pre-stamp-delay":deadline=0
            start=time.monotonic()
            expected=original.call(dict(operation="lookup",path=str(path),deadline_low=deadline,deadline_high=0))
            original_elapsed=time.monotonic()-start
            original.close(False);original=None
            assert guard.capture(log)==(name+"\n").encode(),name
            deadline=time.monotonic_ns()+(40_000_000 if name=="post-stamp-delay" else 5_000_000_000)
            if name=="pre-stamp-delay":deadline=0
            value,observed=natives["observed"].call(packet(path,deadline),callback)
            assert state["fired"]==1 and value==expected,(name,state,expected,value)
            if name in ("post-stamp-delay","pre-stamp-delay"):
                assert original_elapsed>=0.05 and observed["elapsed_seconds"]>=0.05
            if name=="post-stamp-delay":assert value["ok"] and not value["typed_deadline"]
            if name in ("read-timed-out","pre-stamp-delay"):assert not value["typed_deadline"] and not value["ok"]
        finally:
            if original is not None:original.close(True)
            if server:server.close()
        rows.append(save(a,support,guard,"fault-"+name,dict(original=expected,native=value,original_elapsed_seconds=original_elapsed,
            native_transport=observed,actual_original_interpose=support.pin(guard.capture(log)),native_observer=state,
            syscall_fault_domain=True,uninterposed_kernel_authority_claimed=False,server=[] if server is None else server.rows)))
        trees[str(folder)]=frozen_tree(folder)
    return rows,trees

def fd_zero(a,support,guard,natives,fixture_root,library,binary):
    rows=[];trees={};body=identity_body([(b"real-fd-zero",b"comment")])
    folder=fixture_root/"fd-zero";folder.mkdir(mode=0o700);path=folder/"agent"
    server=AgentServer(path,body,linger=0.03)
    log=a.output/"extra-cases/fd-zero-original.log"
    original=Original(a.output/"extra-cases/fd-zero-original",binary,guard,support,dict(LD_PRELOAD=str(library),
        HIA_POOL_AGENT_TEST_FAULT="record-socket-fd0",HIA_POOL_AGENT_TEST_LOG=str(log),HIA_POOL_AGENT_TEST_FD0="1"))
    observations=[]
    try:
        deadline=time.monotonic_ns()+5_000_000_000
        expected=original.call(dict(operation="lookup",path=str(path),deadline_low=deadline,deadline_high=0))
        assert expected["ok"],expected
        original.close(False);original=None
        assert guard.capture(log)==b"record-socket-fd0\n"
        await_server_row(server,1)
        observations.append(dict(domain="original",result=expected,actual_fd_zero=True))
        for ordinal,(domain,native) in enumerate(natives.items(),2):
            before=descriptors()
            saved=fcntl.fcntl(0,fcntl.F_DUPFD_CLOEXEC,64)
            os.close(0);request=None;seen=False;waits=0
            try:
                deadline=time.monotonic_ns()+5_000_000_000
                rc,request=native.begin(packet(path,deadline));assert rc==0 and request.value
                while True:
                    code=native.poll(request)
                    if code!=WAIT:break
                    assert os.readlink("/proc/self/fd/0").startswith("socket:[")
                    seen=True;waits+=1;assert time.monotonic_ns()<deadline
                    time.sleep(0.0002)
                pointer=ctypes.c_void_p();extent=ctypes.c_uint64()
                assert seen and native.result(request,ctypes.byref(pointer),ctypes.byref(extent))==code==extent.value
                raw=ctypes.string_at(pointer,extent.value);value=decode(raw)
                assert value==expected,(domain,value,expected)
                assert native.free(request)==0;request=None
                try:os.fstat(0)
                except OSError as error:assert error.errno==9
                else:raise AssertionError("native FD0 remained owned after free")
            finally:
                if request:assert native.free(request)==0
                os.dup2(saved,0);os.close(saved)
            await_server_row(server,ordinal)
            assert descriptors()==before,(domain,before,descriptors())
            observations.append(dict(domain=domain,result=value,output=raw.hex(),actual_fd_zero=True,waits=waits,
                restored_descriptors=before))
    finally:
        if original is not None:original.close(True)
        server.close()
    trees[str(folder)]=frozen_tree(folder)
    rows.append(save(a,support,guard,"actual-fd-zero",dict(observations=observations,server=server.rows)))
    return rows,trees

def ack_controls(a,support,guard,natives,fixture_root):
    rows=[];trees={};body=identity_body([(b"key",b"comment")])
    native=natives["observed"]
    for index,name in enumerate(("sequence","reserved","policy-full-u64","read-extent","clock-failure")):
        before=descriptors();folder=fixture_root/("ack"+str(index));folder.mkdir(mode=0o700);path=folder/"agent"
        server=AgentServer(path,body,linger=0.02 if name=="clock-failure" else 0)
        state=dict(fired=False)
        @CALLBACK
        def callback(context,stage,action,work,capacity):
            fields=struct.unpack("<16Q",ctypes.string_at(action,128))
            if stage!=1 or state["fired"]:return 0
            if name=="sequence":ctypes.memmove(work+264,WORD(fields[1]+1),8)
            elif name=="reserved":ctypes.memmove(work+296,WORD(1),8)
            elif name=="policy-full-u64" and fields[2]==10:ctypes.memmove(work+336,WORD(fields[10]|(1<<32)),8)
            elif name=="read-extent" and fields[2]==9:ctypes.memmove(work+344,WORD(fields[11]+1),8)
            elif name=="clock-failure" and fields[2]==12:ctypes.memmove(work+336,WORD(NEG(5))+WORD(0),16)
            else:return 0
            state["fired"]=True;return 0
        request=None
        try:
            rc,request=native.begin(packet(path,time.monotonic_ns()+5_000_000_000),callback);assert rc==0 and request.value
            started=time.monotonic()
            while True:
                code=native.poll(request)
                if code!=WAIT:break
                assert time.monotonic()-started<5;time.sleep(0.0002)
            assert state["fired"] and code==INVALID,(name,state,code)
            assert native.poll(request)==INVALID
            pointer=ctypes.c_void_p(1);extent=ctypes.c_uint64(1)
            assert native.result(request,ctypes.byref(pointer),ctypes.byref(extent))==INVALID and not pointer.value and extent.value==0
            assert native.free(request)==0;request=None
        finally:
            if request:assert native.free(request)==0
            server.close()
        after=descriptors();assert before==after,(name,before,after)
        rows.append(save(a,support,guard,"ack-"+name,dict(return_value=code,triggered=state,before=before,after=after,server=server.rows)))
        trees[str(folder)]=frozen_tree(folder)
    return rows,trees

def run(a,support,guard,original,natives,table,fixture_root):
    (a.output/"extra-cases").mkdir()
    library,binary=make_interposer(a,support,guard)
    rows=[];trees={}
    for function,args in ((mutations,(original,natives,fixture_root)),(lifecycle,(original,natives,fixture_root)),
        (fault_controls,(natives,fixture_root,library,binary)),(fd_zero,(natives,fixture_root,library,binary)),
        (ack_controls,(natives,fixture_root))):
        current,bound=function(a,support,guard,*args);rows.extend(current);trees.update(bound)
    for name,before in trees.items():assert frozen_tree(Path(name))==before,name
    support.write(a.output/"EXTRA_FIXTURE_TREES.json",trees);guard.capture(a.output/"EXTRA_FIXTURE_TREES.json")
    return dict(cases=len(rows),rows=rows,actual_socket_mutations=True,actual_fd_zero_both_domains=True,
        actual_pending_drop_both_domains=True,typed_deadline_distinct_from_io_timeout=True,
        post_stamp_has_no_new_await=True,syscall_injection_is_separate_test_domain=True,
        original_loop_or_queue_freeze_claimed=False,interposer=support.pin(guard.capture(library)))
