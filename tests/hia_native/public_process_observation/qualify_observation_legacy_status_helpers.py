#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare original Rust environment admissions with the actual HIA capability.

The original installed startup builds real cells. Additional private immutable
environment tables are controlled process inputs, never public arguments.
Actual helper execution, complete status and public registration are excluded.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import select
import stat
import struct
import sys
import threading
import time
import traceback
from types import ModuleType

SUPPORT_SHA="834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60"
P="authoring/public_process_v1/"
T="tests/hia_native/public_process_observation/"
PTR,U64=ctypes.c_void_p,ctypes.c_uint64
MAXIMUM=(1<<64)-1
INVALID,SHORT,RESOURCE=0xffffffff,0xfffffffe,0xfffffff6

def get(raw,offset):return struct.unpack_from("<Q",raw,offset)[0]
def bind(lib,name,args,result=U64):
    fn=getattr(lib,name);fn.argtypes=args;fn.restype=result;return fn

class Buffer:
    def __init__(self,size):
        self.size=size;self.memory=ctypes.create_string_buffer(size+128)
        ctypes.memset(ctypes.addressof(self.memory),0xa5,size+128)
        self.address=ctypes.addressof(self.memory)+64
    def read(self):
        raw=self.memory.raw;assert raw[:64]==raw[-64:]==b"\xa5"*64
        return raw[64:64+self.size]

def predecessor(path,guard,support):
    value=json.loads(guard.capture(path))
    assert value["status"]=="PASS" and value["all_inputs_terminal_reread"] is True
    for name,row in value["qualification_inputs"].items():
        guard.capture(Path(name),{key:row[key] for key in ("bytes","sha256")})
        assert guard.files[Path(name)]["mode"]==row["mode"] and guard.files[Path(name)]["identity"]==row["identity"],name
    return value

def admission(args,guard,support):
    built=predecessor(args.build/"RESULT.json",guard,support)
    assert built["complete_original_cold_admission"] is True and built["helper_behavior_qualified"] is False
    construction=json.loads(guard.capture(args.build/"CONSTRUCTION.json",built["construction"]))
    assert construction["components"]==built["components"] and construction["mechanical"]==built["mechanical"]
    cm_path=args.runtime/"scripts/public_hia_service_compiler.py"
    cm=support.module("legacy_helpers_qualification_compiler",cm_path,guard.capture(cm_path))
    compiler=cm.CurrentServiceCompiler(args.runtime,args.hepta,args.cold,args.output)
    guard.capture(args.output/"COMPILER_ADMISSION.json")
    old=json.loads(guard.capture(args.build/"COMPILER_ADMISSION.json",construction["compiler_admission"]))
    for key in ("source_identity","source_inputs","profile","cold_receipt","compiler",
                "original_complete_admission_executed","original_physical_phase_readback","cold_limits"):
        assert old[key]==compiler.authority[key],key
    for row in construction["components"].values():
        path=args.build/row["manifest"];meta=json.loads(guard.capture(path,row["manifest_identity"]))
        guard.capture(Path(row["source_path"]),row["source"])
        guard.capture(path.parent/meta["source"],row["source"])
        guard.capture(path.parent/meta["image"],row["image_identity"])
        assert meta["source_sha256"]==row["source"]["sha256"] and meta["image_sha256"]==row["image_identity"]["sha256"]
    reader,proof=support.loader(args.runtime,guard);images=reader.load_images(args.runtime,args.build)
    assert set(images)==set(construction["components"]) and len(images)==8
    actual={name:ctypes.string_at(image._address,image._size) for name,image in images.items()}
    assert all(support.pin(raw)==construction["components"][name]["image_identity"] for name,raw in actual.items())
    original=predecessor(args.original/"RESULT.json",guard,support)
    assert original["behavior_executed"] is False
    row=original["original"]["binary"];binary=Path(row["path"])
    guard.capture(binary,{key:row[key] for key in ("bytes","sha256")})
    for row in construction["mechanical"]["libraries"].values():
        guard.capture(Path(row["path"]),{key:row[key] for key in ("bytes","sha256")})
    return compiler,images,actual,construction,proof,binary,original

def identity(fd):
    info=os.fstat(fd);raw=os.pread(fd,info.st_size,0);assert len(raw)==info.st_size
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),offset=os.lseek(fd,0,os.SEEK_CUR),
        mode=info.st_mode&0o777,seals=fcntl.fcntl(fd,fcntl.F_GET_SEALS),
        cloexec=fcntl.fcntl(fd,fcntl.F_GETFD)==fcntl.FD_CLOEXEC)

def fd_set():return set(os.listdir("/proc/self/fd"))

class Native:
    def __init__(self,library,images,cell,environment,anchor,actual_environment=False,policy=None):
        self.library=library;self.images=images;self.cell=cell;self.rows=[];self.held=[]
        self.environment_bytes=[key+b"="+value for key,value in environment.items()]
        self.environment=(ctypes.c_char_p*(len(self.environment_bytes)+1))(*self.environment_bytes,None)
        if actual_environment:
            self.environment=ctypes.POINTER(ctypes.c_char_p).in_dll(ctypes.CDLL(None),"environ")
        self.cap5=bind(library,"status_test_new",[PTR,PTR],PTR)(images["status_helpers"]._address,ctypes.addressof(cell))
        assert self.cap5
        self.im=(PTR*3)(policy or images["legacy_helpers"]._address,images["sha256"]._address,images["metadata"]._address)
        self.cap=bind(library,"runtime_observation_legacy_helpers_new_native",[PTR,PTR,PTR,PTR],PTR)(
            ctypes.addressof(self.im),self.cap5,ctypes.cast(self.environment,PTR),anchor)
        assert self.cap
        self.methods={action:bind(library,"runtime_observation_legacy_helpers_"+name+"_native",[PTR,U64,PTR,U64])
            for action,name in ((1,"selected"),(2,"acquire"))}
    def invoke(self,action,role,capacity=128):
        out=Buffer(capacity);code=self.methods[action](self.cap,role,out.address,capacity);raw=out.read()
        self.rows.append(dict(action=action,role=role,capacity=capacity,code=code,output=raw))
        if code!=128:
            assert raw==b"\xa5"*capacity
            return code,raw
        assert capacity>=128 and raw[:8]==b"PJSER001" and get(raw,8)==action and get(raw,16)==role
        assert get(raw,80)==(self.cell.value or 0) and get(raw,112)==get(raw,120)==0
        assert get(raw,24)<=1 and get(raw,32)<=2 and get(raw,40)<=1 and get(raw,56)<=2
        return code,raw[:128]
    def describe(self,role,result,errno):
        code,raw=result;assert code==128,(role,hex(code),raw.hex())
        if get(raw,40):
            assert get(raw,48)==MAXIMUM and get(raw,56)==0
            kind=get(raw,64);number=get(raw,72)
            if role==0:
                errors={1:"missing HIA wire image",2:"HIA wire image must be absolute",3:"missing HIA wire digest",
                    4:"HIA helper source must be a regular file",5:"invalid HIA wire image identity",
                    7:"failed to write whole buffer"}
                core=errno[number] if kind==6 else errors[kind]
                error="HIA job observation admission failed: "+core
            else:
                error="HIA systemd lifecycle state unavailable" if role==3 else "HIA terminal job state unavailable"
            return dict(role=role,selected=bool(get(raw,24)),ok=False,error=error,chain=error)
        fd=get(raw,48);ownership=get(raw,56);assert ownership==(2 if role==4 else 1)
        self.held.append((fd,ownership))
        return dict(role=role,selected=bool(get(raw,24)),ok=True,ownership=ownership,fd=fd,identity=identity(fd))
    def close(self):
        for fd,ownership in self.held:
            if ownership==2:os.close(fd)
        cached={fd for fd,ownership in self.held if ownership==1}
        assert bind(self.library,"runtime_observation_legacy_helpers_free_native",[PTR])(self.cap)==0
        self.cap=None
        assert bind(self.library,"status_test_free",[PTR])(self.cap5)==0;self.cap5=None
        for fd in cached:
            try:os.fstat(fd)
            except OSError as error:assert error.errno==9
            else:raise AssertionError("cache loan remained open after both owners retired")

def fixture_snapshot(root,support):
    values={}
    for path in sorted(root.rglob("*")):
        before=path.lstat();kind=stat.S_IFMT(before.st_mode)
        row=dict(mode=stat.S_IMODE(before.st_mode),kind=kind,device=before.st_dev,inode=before.st_ino,
            links=before.st_nlink,size=before.st_size,mtime_ns=before.st_mtime_ns,ctime_ns=before.st_ctime_ns)
        if stat.S_ISLNK(before.st_mode):row["target"]=os.readlink(path)
        elif stat.S_ISREG(before.st_mode):row.update(support.pin(path.read_bytes()))
        after=path.lstat()
        assert all(getattr(before,k)==getattr(after,k) for k in ("st_dev","st_ino","st_mode","st_nlink","st_size","st_mtime_ns","st_ctime_ns"))
        values[str(path)]=row
    return values

def make_environment(root,spec,paths,pins,fixture):
    root.mkdir(parents=True)
    data=bytes((i*37+13)&255 for i in range(spec.get("size",97)))
    image=root/("image-\u03b2" if spec.get("shape")=="unicode" else "image")
    shape=spec.get("shape","regular")
    if shape=="directory":image.mkdir()
    elif shape=="fifo":os.mkfifo(image)
    elif shape=="missing":pass
    elif shape in ("symlink","dangling"):
        target=root/"target"
        if shape=="symlink":target.write_bytes(data)
        image.symlink_to(target.name)
    elif shape=="nonutf8":
        image=Path(os.fsdecode(os.fsencode(root)+b"/image-\xff"));image.write_bytes(data)
    else:image.write_bytes(data)
    if spec.get("fixture"):
        image.write_bytes(fixture);data=fixture
    path=os.fsencode(image)
    if "path" in spec:path=spec["path"]
    digest=hashlib.sha256(data).hexdigest().encode()
    if "digest" in spec:digest=spec["digest"]
    if spec.get("upper"):digest=digest.upper()
    values={}
    for role in spec.get("env_roles",range(4)):
        if spec.get("path_present",True):values[paths[role]]=path
        if spec.get("pin_present",True):values[pins[role]]=digest
    if spec.get("raw_env"):
        values[paths[4]]=path
    return values,data

def mutate(environment,change,paths):
    path=Path(os.fsdecode(environment[paths[change["role"]]]))
    if change["action"]=="remove":path.unlink()
    else:path.write_bytes(bytes.fromhex(change["bytes"]))

def partition(values):
    seen={};return [seen.setdefault(value,len(seen)) for value in values]

def comparable(row):return {k:v for k,v in row.items() if k!="fd"}

def capture_calls(commands,label,calls):
    values=[]
    for index,call in enumerate(calls):
        row=dict(call);raw=row.pop("output")
        row["output"]=commands.evidence(label+f"-native-{index:03d}.bin",raw);values.append(row)
    return values

def scenario(args,guard,commands,support,startup,carrier,library,images,anchor,oracle,paths,pins,spec,final_fixtures):
    label=spec["label"];root=args.output/"fixtures"/label
    fixture=guard.capture(Path(args.fixture_path))
    env_r,data=make_environment(root/"rust",spec,paths,pins,fixture)
    env_n,_=make_environment(root/"native",spec,paths,pins,fixture)
    manifest,pinvalue=None,"";version=spec.get("version",0)
    if version:
        release=root/"release"
        files=startup.make_release(release,carrier.names,carrier.catalog,fixture,version)
        manifest=release/carrier.names[0];pinvalue=startup.write_manifest(manifest,files,version)
        guard.tree(release)
    before=fixture_snapshot(root,support)
    command=dict(roles=spec.get("roles",list(range(5))),rounds=spec.get("rounds",2),concurrent=spec.get("concurrent",False),
        manifest=str(manifest) if manifest else None,pin=pinvalue,mutation=spec.get("mutation"))
    environment=dict(os.environ)
    for key in (*paths,*pins):environment.pop(key.decode(),None)
    environment.update({key.decode():os.fsdecode(value) for key,value in env_r.items()})
    original=json.loads(commands.run("original-"+label,[oracle],body=json.dumps(command,sort_keys=True).encode(),timeout=20,env=environment))
    expected_environment=[dict(key=key.decode(),value_bytes=list(env_r[key]) if key in env_r else None) for key in (*paths,*pins)]
    assert original["environment"]==expected_environment
    errno=dict(original["errno_display"])
    baseline=fd_set();cell=PTR();owner=None;events=[]
    if version:
        owner,installed,events=carrier.invoke(manifest,pinvalue,cell)
        assert owner is not None and installed["version"]==version
    native=Native(library,images,cell,env_n,anchor)
    selected=[];rows=[]
    try:
        for role in command["roles"]:
            code,raw=native.invoke(1,role);assert code==128
            selected.append(bool(get(raw,24)))
        assert selected==original["selections"]
        if command["concurrent"]:
            assert len(command["roles"])==1;role=command["roles"][0];barrier=threading.Barrier(16)
            def run():barrier.wait(timeout=5);return native.invoke(2,role)
            with ThreadPoolExecutor(max_workers=16) as pool:
                futures=[pool.submit(run) for _ in range(16)]
                results=[future.result(timeout=5) for future in futures]
            rows=[native.describe(role,result,errno) for result in results]
        else:
            for round_ in range(command["rounds"]):
                if round_==1 and command["mutation"]:mutate(env_n,command["mutation"],paths)
                for role in command["roles"]:rows.append(native.describe(role,native.invoke(2,role),errno))
        assert [comparable(row) for row in rows]==[comparable(row) for row in original["rows"]],(label,rows,original["rows"])
        terminal=[identity(fd) for fd,_ in native.held]
        assert terminal==original["terminal_identities"]
        assert partition([fd for fd,_ in native.held])==partition(original["descriptors"])
        output=capture_calls(commands,label,native.rows)
        result=dict(label=label,version=version,original=original,native=rows,selections=selected,
            semantic_comparison_exact=True,descriptor_partition=partition([fd for fd,_ in native.held]),
            calls=output,installed_startup_events=events,
            environment_bytes={key.decode():list(value) for key,value in env_n.items()},before=before)
    finally:
        native.close()
        if owner is not None:
            carrier.retire(owner,cell)
    assert fd_set()==baseline,(label,"descriptor leak")
    after=fixture_snapshot(root,support);result["after"]=after;final_fixtures[root]=after
    return result

def raw_controls(args,commands,library,images,anchor,paths,pins,fixture,errno):
    root=args.output/"raw-fixture";root.mkdir();path=root/"image";path.write_bytes(fixture)
    env={paths[0]:os.fsencode(path),pins[0]:hashlib.sha256(fixture).hexdigest().encode()}
    cell=PTR();native=Native(library,images,cell,env,anchor);rows=[]
    try:
        for action in (1,2):
            for role in (0,4,5,MAXIMUM):
                for capacity in (0,127):
                    code,raw=native.invoke(action,role,capacity)
                    assert code==(INVALID if role>4 else SHORT)
                    rows.append(dict(action=action,role=role,capacity=capacity,code=code))
        for action in (1,2):
            out=Buffer(128);code=native.methods[action](None,0,out.address,128)
            assert code==INVALID and out.read()==b"\xa5"*128;rows.append(dict(null_cap=True,action=action,code=code))
        code,raw=native.invoke(2,0);assert code==128
        row=native.describe(0,(code,raw),errno);assert row["ok"] and get(raw,88)==1
        code,cached=native.invoke(2,0);assert code==128 and get(cached,88)==0 and get(cached,96)==2
        native.describe(0,(code,cached),errno)
        assert get(raw,48)==get(cached,48)
    finally:native.close()
    return dict(controls=rows,calls=capture_calls(commands,"raw-controls",native.rows))

def mechanical_controls(args,commands,library,images,anchor,paths,pins,fixture,errno):
    # Synchronous private hooks are test-only. Their rows do not claim that the
    # original Rust syscall ran under the same injected failure.
    libc=ctypes.CDLL(None,use_errno=True)
    syscall=libc.syscall;syscall.argtypes=[ctypes.c_long]*7;syscall.restype=ctypes.c_long
    HOOK=ctypes.CFUNCTYPE(U64,PTR,U64,U64,U64,U64,U64,U64,U64)
    observe=bind(library,"runtime_observation_legacy_helpers_observed_native",[PTR,PTR,PTR])
    results=[]
    for label,number,error,special in (("open",257,13,""),("read",0,5,""),("memfd",319,24,""),
        ("write",1,5,""),("write-zero",1,0,"zero"),("chmod",91,1,""),
        ("seals",72,1,""),("rewind",8,29,""),("read-eintr",0,4,"retry"),("write-eintr",1,4,"retry")):
        root=args.output/("fault-"+label);root.mkdir();path=root/"image";path.write_bytes(fixture)
        env={paths[r]:os.fsencode(path) for r in range(4)}
        env.update({pins[r]:hashlib.sha256(fixture).hexdigest().encode() for r in range(4)})
        baseline=fd_set();cell=PTR();native=Native(library,images,cell,env,anchor)
        trace=[];injected=False;callback_errors=[]
        def callback(context,n,a,b,c,d,e,f):
            nonlocal injected
            try:
                if n==number and not injected:
                    injected=True;result=0 if special=="zero" else -error
                else:
                    ctypes.set_errno(0);result=syscall(n,a,b,c,d,e,f)
                    if result==-1:result=-ctypes.get_errno()
                trace.append(dict(number=n,result=result,argument0=a))
                return result&MAXIMUM
            except BaseException:
                callback_errors.append(traceback.format_exc());return (-5)&MAXIMUM
        hook=HOOK(callback);assert observe(native.cap,ctypes.cast(hook,PTR),None)==0
        try:
            first=native.invoke(2,0);row=native.describe(0,first,errno);count=len(trace)
            second=native.invoke(2,0);again=native.describe(0,second,errno)
            assert comparable(row)==comparable(again) and len(trace)==count
            assert injected and not callback_errors
            if special=="retry":assert row["ok"]
            else:
                assert not row["ok"] and get(first[1],64)==(7 if special=="zero" else 6)
                assert get(first[1],72)==error
            assert native.describe(1,native.invoke(2,1),errno)["ok"]
            results.append(dict(label=label,first=row,cached=again,syscalls=trace,original_rust_fault_injected=False,
                calls=capture_calls(commands,"fault-"+label,native.rows)))
        finally:native.close()
        assert fd_set()==baseline,(label,"descriptor leak")
    # Full-width return and prefix controls use a separate forged HIA policy.
    POLICY=ctypes.CFUNCTYPE(U64,PTR,U64,PTR,U64,PTR,U64)
    for code in ((1<<32)|128,(1<<32)|INVALID,0,127,129,MAXIMUM):
        def forged(s,n,o,c,w,wc):
            ctypes.memset(o,0x31,min(c,128));return code
        fn=POLICY(forged);cell=PTR()
        native=Native(library,images,cell,{},anchor,policy=ctypes.cast(fn,PTR).value)
        try:
            result,raw=native.invoke(2,0);assert result==INVALID
            results.append(dict(forged_policy=True,return_code=code,rejected=result,output_unchanged=True,
                calls=capture_calls(commands,"forged-"+str(code),native.rows)))
        finally:native.close()
    return results

def zero_descriptor_controls(args,guard,commands,support,library,images,anchor,oracle,paths,pins,fixture):
    rows=[]
    for role in range(4):
        root=args.output/("zero-fd-"+str(role));root.mkdir();path=root/"image";path.write_bytes(fixture)
        environment=dict(os.environ)
        for key in (*paths,*pins):environment.pop(key.decode(),None)
        values={paths[role]:os.fsencode(path),pins[role]:hashlib.sha256(fixture).hexdigest().encode()}
        environment.update({k.decode():os.fsdecode(v) for k,v in values.items()})
        command=dict(roles=[role],rounds=2,close_stdin=True)
        original=json.loads(commands.run("original-zero-fd-"+str(role),[oracle],
            body=json.dumps(command,sort_keys=True).encode(),timeout=20,env=environment))
        assert original["descriptors"]==[0,0]
        errno=dict(original["errno_display"])
        read,write=os.pipe();pid=os.fork()
        if pid==0:
            os.close(read)
            try:
                os.close(0)
                native=Native(library,images,PTR(),values,anchor)
                try:
                    output=[native.describe(role,native.invoke(2,role),errno) for _ in range(2)]
                    assert [r["fd"] for r in output]==[0,0]
                    calls=[dict(**{k:v for k,v in c.items() if k!="output"},output_hex=c["output"].hex()) for c in native.rows]
                finally:native.close()
                result=dict(status="PASS",rows=output,calls=calls)
            except BaseException:result=dict(status="FAIL",traceback=traceback.format_exc())
            raw=json.dumps(result,sort_keys=True).encode();at=0
            while at<len(raw):at+=os.write(write,raw[at:])
            os.close(write);os._exit(0 if result["status"]=="PASS" else 1)
        os.close(write);raw=bytearray();deadline=time.monotonic()+20
        try:
            while True:
                remaining=deadline-time.monotonic();assert remaining>0,"zero-FD child exceeded original case budget"
                readable,_,_=select.select([read],[],[],remaining);assert readable
                chunk=os.read(read,65536)
                if not chunk:break
                raw.extend(chunk);assert len(raw)<=65536
            waited,status=os.waitpid(pid,0);assert waited==pid and status==0,(status,bytes(raw))
        except BaseException:
            try:os.kill(pid,9)
            except ProcessLookupError:pass
            try:os.waitpid(pid,0)
            except ChildProcessError:pass
            raise
        finally:os.close(read)
        actual=json.loads(raw);assert actual["status"]=="PASS"
        assert actual["rows"]==original["rows"]
        evidence=commands.evidence("zero-fd-"+str(role)+"-native.json",bytes(raw))
        guard.tree(root);rows.append(dict(role=role,original=original,native=actual,evidence=evidence))
    return rows

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","build","original","source","support","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args()
    for name in ("runtime","hepta","cold","build","original","source","support"):
        setattr(args,name,getattr(args,name).resolve(strict=True))
    args.output=args.output.absolute();args.output.mkdir(mode=0o700);os.umask(0o022)
    raw=args.support.read_bytes();assert hashlib.sha256(raw).hexdigest()==SUPPORT_SHA
    support=ModuleType("legacy_helpers_qualification_support");support.__file__=str(args.support)
    exec(compile(raw,str(args.support),"exec",dont_inherit=True),support.__dict__)
    guard=support.Guard();commands=support.Commands(args.output,guard);start=time.monotonic();images={}
    report=dict(schema="hepta.runtime.legacy-status-helpers-qualification.v1",status="FAIL",
        full_status_qualified=False,helper_executed=False,public_route_qualified=False,
        initial_environment_only=True,environment_mutation_not_implemented=True)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        assert os.sysconf("SC_PAGE_SIZE")==4096 and ctypes.sizeof(PTR)==8
        guard.capture(args.support);guard.capture(Path(__file__));guard.capture(Path(sys.executable).resolve(strict=True))
        for name in ("LD_PRELOAD","LD_AUDIT","LD_LIBRARY_PATH"):assert not os.environ.get(name),name
        compiler,images,actual,construction,loader,oracle,original=admission(args,guard,support)
        library_path=Path(construction["mechanical"]["libraries"]["production"]["path"])
        startup,carrier,startup_proof,_=support.original_startup(args,guard,images,library_path)
        library=carrier.library
        observed=ctypes.CDLL(construction["mechanical"]["libraries"]["observed"]["path"])
        args.fixture_path=construction["mechanical"]["fixture"]["path"]
        fixture=guard.capture(Path(args.fixture_path),{k:construction["mechanical"]["fixture"][k] for k in ("bytes","sha256")})
        authority=guard.capture(args.runtime/"src/mcp/hia_request_prepare.rs").decode()
        def key(symbol):
            found=re.findall(r"const "+symbol+r': &str = "([^"\n]+)";',authority);assert len(found)==1
            return found[0].encode()
        paths=[key("JOB_"+role+"_PATH") for role in ("POLL","WITNESS","TERMINAL","LIFECYCLE","TERMINAL_RECEIPT")]
        pins=[key("JOB_"+role+"_SHA") for role in ("POLL","WITNESS","TERMINAL","LIFECYCLE")]
        anchor=Buffer(32);ctypes.memset(anchor.address,0,32)
        assert bind(library,"legacy_helpers_test_anchor_init",[PTR])(anchor.address)==0
        # This first capability borrows the process's real initial environment;
        # the following cases use explicitly identified private test tables.
        actual_environment={os.fsencode(k):os.fsencode(v) for k,v in os.environ.items()}
        assert not set(paths+pins)&set(actual_environment)
        native=Native(library,images,PTR(),{},anchor.address,actual_environment=True)
        try:
            initial=[]
            for role in range(5):
                code,value=native.invoke(1,role);assert code==128 and get(value,24)==0
                initial.append(value.hex())
        finally:native.close()
        specs=[dict(label="absent",path_present=False,pin_present=False),
            dict(label="path-only",pin_present=False),dict(label="pin-only",path_present=False),
            dict(label="relative",path=b"relative",pin_present=False),dict(label="empty-path",path=b""),
            dict(label="nonutf8-pin",digest=b"\xff"),dict(label="wrong-digest",digest=b"0"*64),
            dict(label="uppercase-digest",upper=True),dict(label="empty-pin",digest=b""),
            dict(label="nonutf8-path",shape="nonutf8"),dict(label="unicode-path",shape="unicode"),
            dict(label="symlink",shape="symlink"),dict(label="directory",shape="directory"),
            dict(label="fifo",shape="fifo"),dict(label="missing",shape="missing"),
            dict(label="dangling",shape="dangling"),dict(label="empty",size=0),
            dict(label="one-byte",size=1),dict(label="exact-limit",size=1<<20),
            dict(label="over-limit",size=(1<<20)+1),dict(label="bad-pin-missing-file",shape="missing",digest=b"x"),
            dict(label="relative-invalid-pin",path=b"relative",digest=b"\xff"),
            dict(label="raw-environment-ignored",raw_env=True),
            dict(label="success-file-removed",roles=[0],env_roles=[0],mutation=dict(role=0,action="remove")),
            dict(label="failure-file-created",shape="missing",roles=[0],env_roles=[0],
                 mutation=dict(role=0,action="write",bytes=bytes((i*37+13)&255 for i in range(97)).hex()))]
        # Original install rejects per-role environment selectors before any
        # role acquisition. Installed cases therefore use that admitted empty
        # selector domain; environment fallback is exercised without install.
        for version in range(27):specs.append(dict(label="installed-v"+str(version),version=version,fixture=True,env_roles=[]))
        for role in range(4):
            for failure in (False,True):specs.append(dict(label=f"concurrent-{role}-{int(failure)}",roles=[role],
                env_roles=[role],concurrent=True,**(dict(digest=b"wrong") if failure else {})))
        final_fixtures={};cases=[]
        for spec in specs:
            case=scenario(args,guard,commands,support,startup,carrier,library,images,anchor.address,oracle,paths,pins,spec,final_fixtures)
            cases.append(case);print(json.dumps(dict(case=spec["label"],rows=len(case["native"]),status="PASS")),flush=True)
        errno=dict(cases[0]["original"]["errno_display"])
        raw=raw_controls(args,commands,library,images,anchor.address,paths,pins,fixture,errno)
        mechanical=mechanical_controls(args,commands,observed,images,anchor.address,paths,pins,fixture,errno)
        zero=zero_descriptor_controls(args,guard,commands,support,library,images,anchor.address,oracle,paths,pins,fixture)
        for root,value in final_fixtures.items():assert fixture_snapshot(root,support)==value,root
        for path in args.output.iterdir():
            if path.is_dir() and (path.name=="raw-fixture" or path.name.startswith("fault-")):guard.tree(path)
        for name,image in images.items():assert ctypes.string_at(image._address,image._size)==actual[name],name
        for line in Path("/proc/self/maps").read_text().splitlines():
            fields=line.split(maxsplit=5)
            if len(fields)==6 and fields[5].startswith("/") and not fields[5].endswith(" (deleted)"):
                path=Path(fields[5]).resolve(strict=True)
                if path.is_file():guard.capture(path)
        support.write(args.output/"COMMANDS.json",commands.rows);guard.capture(args.output/"COMMANDS.json")
        assert json.loads((args.output/"COMMANDS.json").read_bytes())==commands.rows
        compiler._recheck();guard.recheck()
        report.update(status="PASS",counts=dict(original_rust_processes=len(cases)+len(zero),scenarios=len(cases)+len(zero),
            semantic_rows=sum(len(c["native"]) for c in cases)+sum(len(c["native"]["rows"]) for c in zero),
            semantic_native_calls=sum(len(c["calls"]) for c in cases)+sum(len(c["native"]["calls"]) for c in zero),
            raw_controls=len(raw["controls"]),mechanical_controls=len(mechanical),zero_descriptor_controls=len(zero)),cases=cases,raw_controls=raw,
            zero_descriptor_controls=zero,
            mechanical_controls=mechanical,actual_initial_environment_selected=initial,
            private_test_environment_tables_explicit=True,original_fixture_projection=startup_proof,
            selected_loader=loader,construction=construction,original_rust=original["original"],
            all_inputs_terminal_reread=True,fixture_files_terminal_reread=True,actual_images_terminal_reread=True,
            commands_exact_memory_and_streams_bound=True,qualification_inputs=guard.identities())
    except BaseException:
        report["traceback"]=traceback.format_exc();raise
    finally:
        report["elapsed_seconds"]=time.monotonic()-start;support.write(args.output/"RESULT.json",report)
        for image in images.values():image.close()
        print(json.dumps({k:report[k] for k in ("status","elapsed_seconds","counts") if k in report}),flush=True)

if __name__=="__main__":
    sys.dont_write_bytecode=True
    main()
