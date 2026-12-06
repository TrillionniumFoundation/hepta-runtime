#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fresh private-directory/socket native owner versus complete original Rust."""
import argparse
import ast
import ctypes
import hashlib
import json
import mmap
import os
from pathlib import Path
import shlex
import shutil
import socket
import stat
import struct
import sys
import time
import traceback
from types import ModuleType
SUPPORT_SHA="834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60"
PRIMITIVE_SHA="359c750c49f72973d38472627cbd31adf24daa4bcbcf30ab887fe4b0831c2a48"
Q=lambda *v:struct.pack("<"+"Q"*len(v),*v)
P="authoring/public_process_v1/"
T="tests/hia_native/public_process_observation/"

def constructor(base,a,support,guard,commands):
    original=support.selected_source(guard.capture(a.primitive_support).decode(),("construct",))
    changes=[
      ('source_files = ["pool_profile_native_support.h", "pool_profile_file_native_bridge.h",\n        "pool_profile_file_native_bridge.c", "pool_system_resolution_native_bridge.h",\n        "pool_system_resolution_native_bridge.c"]',
       'source_files = ["pool_profile_native_support.h", "pool_profile_directory_native_bridge.h",\n        "pool_profile_directory_native_bridge.c", "author_pool_profile_directory.py",\n        "pool_profile_directory.pseudo"]'),
      ('for domain, stem in (("pool_profile_policy", "pool_profile_policy"),\n                         ("pool_profile_file", "pool_profile_file"),\n                         ("pool_system_resolution", "pool_system_resolution")):',
       'for domain, stem in (("pool_profile_policy", "pool_profile_policy"),\n                         ("pool_profile_directory", "pool_profile_directory")):'),
      ('author_path = a.reference / ("author_" + stem + ".py")',
       'author_path = (a.source if stem == "pool_profile_directory" else a.reference) / ("author_" + stem + ".py")'),
      ('for name, digest in author.REFERENCES.items():',
       'for name, digest in (author.REFERENCES if hasattr(author, "REFERENCES") else author.PINS).items():'),
      ('members.update(pool_profile_sha_stream=a.hepta / "examples/hia_bootstrap/cold_sha256_stream.hepta",\n        pool_profile_error_text=',
       'members.update(pool_profile_error_text='),
      ('for stem in ("pool_profile_file_native_bridge", "pool_system_resolution_native_bridge")',
       'for stem in ("pool_profile_directory_native_bridge",)'),
      ('["-DHIA_POOL_FILE_NATIVE_OBSERVED", "-DHIA_POOL_RESOLUTION_NATIVE_OBSERVED"]',
       '["-DHIA_POOL_DIRECTORY_NATIVE_OBSERVED"]'),
      ('"runtime_pool_profile_file_run_native"', '"runtime_pool_profile_directory_run_native"'),
    ]
    derived=original
    for old,new in changes:
        assert derived.count(old)==1,(old,derived.count(old))
        derived=derived.replace(old,new)
    inverse=derived
    for old,new in reversed(changes):
        assert inverse.count(new)==1
        inverse=inverse.replace(new,old)
    assert inverse==original
    namespace=dict(base.__dict__)
    module=support.module("pool_directory_constructor",a.primitive_support,derived,namespace)
    compiler,receipt=module.construct(a,support,guard,commands)
    relation=dict(original=support.pin(original.encode()),derived=support.pin(derived.encode()),
        complete_original_constructor_inverse=True,changes=changes,
        normal_current_compiler_and_all_admission_checks_retained=True)
    support.write(a.output/"CONSTRUCTOR_RELATION.json",relation)
    guard.capture(a.output/"CONSTRUCTOR_RELATION.json")
    return compiler,receipt,relation

class Images(ctypes.Structure):
    _fields_=[(name,ctypes.c_void_p) for name in ("directory","policy","error_text","metadata")]

def request(value):
    path=bytes.fromhex(value["path"])
    op=0 if value["kind"]=="directory" else 1 if value["strict"] else 2
    return b"HPODQ001"+Q(op,os.geteuid(),len(path),0,0,0,0)+path

def decode(raw):
    assert len(raw)>=144 and raw[:8]==b"HPODR001"
    words=struct.unpack("<8Q",raw[:64])
    assert words[1] in (0,1) and words[4:]==(0,0,0,0) and len(raw)==144+words[3]
    if words[1]:
        assert raw[64:144]==bytes(80)
        return dict(ok=False,error=raw[144:].decode())
    assert words[2]==words[3]==0
    return dict(ok=True,value=dict(stamp=list(struct.unpack("<10Q",raw[64:144]))))

def qualify(a,base,support,guard,commands,receipt):
    reader,loader=support.loader(a.runtime,guard)
    images=reader.load_images(a.runtime,a.output)
    original_images={name:ctypes.string_at(v._address,v._size) for name,v in images.items()}
    start=a.runtime/(T+"qualify_controller_startup.py")
    selected=support.selected_source(guard.capture(start).decode(),("Guarded","native_call"))
    bounded=support.module("pool_directory_guarded",start,selected,dict(ctypes=ctypes,mmap=mmap))
    namespace=dict(base.__dict__,Guarded=bounded.Guarded,native_call=bounded.native_call,load_images=lambda *_:images)
    pp=a.reference/"qualify_pool_profile_policy.py"
    policy=support.module("pool_directory_original_policy",pp,base.complete_declarations(guard.capture(pp).decode()),namespace)
    for image in images.values():policy.full_u64_entry(image)
    libraries={name:ctypes.CDLL(str(a.output/value["path"])) for name,value in receipt["carrier_libraries"].items()}
    anchor=(ctypes.c_uint64*4)()
    init=libraries["production"].pool_primitives_test_anchor_init
    init.argtypes,init.restype=[ctypes.c_void_p],ctypes.c_uint64
    assert init(ctypes.byref(anchor))==0
    held=[];calls=[];effects=[];rows=[];controls=[]
    binary,oracle_receipt,original_proof=base.original(a,"file",support,guard,commands)
    CALLBACK=ctypes.CFUNCTYPE(None,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint64)
    functions={}
    for label,library in libraries.items():
        f=library.runtime_pool_profile_directory_run_native
        f.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p]
        f.restype=ctypes.c_uint64
        free=library.runtime_pool_profile_directory_result_free_native
        free.argtypes,free.restype=[ctypes.c_void_p],ctypes.c_uint64
        observed=None
        if label=="observed":
            observed=library.runtime_pool_profile_directory_run_observed_native
            observed.argtypes=f.argtypes+[CALLBACK,ctypes.c_void_p];observed.restype=ctypes.c_uint64
        functions[label]=(f,free,observed)

    def run(wire,label="production",hook=None,child=None):
        errors=[];trace=[]
        def callback(context,phase,action,work,workcap):
            try:
                assert workcap==65536
                f=list(struct.unpack("<16Q",ctypes.string_at(action,128)))
                source=ctypes.string_at(work+f[6],f[7]) if f[7] else b""
                destination=ctypes.string_at(work+f[8],f[9]) if f[9] else b""
                trace.append(dict(phase=phase,frame=f,source=source.hex(),destination=destination.hex()))
                if hook is not None:hook(phase,f,work,action)
            except BaseException:
                errors.append(traceback.format_exc())
        wrapped=CALLBACK(callback)
        bundle=Images(child or images["pool_profile_directory"]._address,images["pool_profile_policy"]._address,
            images["pool_profile_error_text"]._address,images["pool_statx_metadata"]._address)
        raw=ctypes.create_string_buffer(wire);result=base.Result()
        f,free,observed=functions[label]
        fds=set(os.listdir("/proc/self/fd"))
        argv=[ctypes.byref(bundle),ctypes.byref(anchor),raw,len(wire),ctypes.byref(result)]
        code=f(*argv) if label=="production" else observed(*argv,wrapped,None)
        assert not errors,errors
        data=ctypes.string_at(result.bytes,result.extent) if code==0 else b""
        if code==0:assert result.live_handles==0
        else:assert bytes(result)==bytes(ctypes.sizeof(result))
        assert free(ctypes.byref(result))==0
        assert set(os.listdir("/proc/self/fd"))==fds,("leak",label,wire)
        index=len(calls);evidence=dict(label=label,return_u64=code,input=wire.hex(),output=data.hex(),effects=trace)
        path=a.output/"raw"/(str(index)+".json")
        support.write(path,evidence);guard.capture(path)
        calls.append(dict(path=str(path),**support.pin(guard.capture(path))))
        return code,data,trace

    try:
        (a.output/"raw").mkdir()
        cases,held=policy.corpus(a.output/"f")
        original_cases=[x["original"] for x in cases if x["original"]["kind"] in ("directory","socket")]
        assert len(original_cases)==11
        fixture=a.output/"f"
        directory=fixture/"directory-700";sock=fixture/"socket-600"
        def value(kind,path,strict=False):
            row=dict(kind=kind,path=os.fsencode(path).hex())
            if kind=="socket":row["strict"]=strict
            return row
        extra=[]
        link=fixture/"directory-link";link.symlink_to(directory,target_is_directory=True)
        slink=fixture/"socket-link";slink.symlink_to(sock)
        for path in (directory,fixture,fixture/"file-600",fixture/"missing",link,Path("/"),
                     str(directory)+"/",str(directory).replace("/f/","//f//"),
                     str(directory)+"/.",str(directory)+"/../directory-700"):
            extra.append(value("directory",path))
        for path in (sock,str(sock)+"/",str(sock).replace("/f/","//f//"),
                     slink,fixture/"file-600",fixture/"missing",directory,Path("/"),"relative",b"/bad\xff"):
            for strict in (False,True):extra.append(value("socket",path,strict))
        all_cases=original_cases+extra
        raw=b"".join((json.dumps(v,sort_keys=True)+"\n").encode() for v in all_cases)
        original=commands.run("directory-complete-original-observations",[binary],body=raw,timeout=30)
        wanted=[json.loads(row) for row in original.splitlines()]
        assert len(wanted)==len(all_cases)
        for i,(case,expected) in enumerate(zip(all_cases,wanted,strict=True)):
            for label in ("production","observed"):
                code,data,trace=run(request(case),label)
                assert code==0,(i,case,expected,code,trace)
                actual=decode(data)
                assert actual==expected,(i,case,expected,actual)
                rows.append(dict(case=case,expected=expected,label=label,original_case=i<11))
        # Deliberately change the physical parent between original syscall
        # boundaries. These are additional transport/fence controls, not Rust
        # callbacks or replacements for the complete original observations.
        for boundary in ("first-parent-stat","socket-stat"):
            parent=fixture/("m0" if boundary=="first-parent-stat" else "m1");parent.mkdir(mode=0o700)
            path=parent/"s";s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);s.bind(str(path));path.chmod(0o600)
            changed=[]
            def mutation(phase,f,work,action):
                target=4 if boundary=="first-parent-stat" else 5
                if phase==1 and f[2]==target and not changed:
                    parent.chmod(0o750);changed.append(True)
            try:
                code,data,_=run(request(value("socket",path,False)),"observed",mutation)
                assert changed and code==0
                observed=decode(data)
                assert observed==dict(ok=False,error="observation socket directory must be private and account-owned"),observed
                controls.append(dict(kind=boundary,expected=observed))
            finally:
                parent.chmod(0o700);s.close()
        # The response remains the stat observed before a later socket mode
        # change. Agent equality is a distinct before/after outer method.
        parent=fixture/"point";parent.mkdir(mode=0o700)
        path=parent/"s";s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);s.bind(str(path));path.chmod(0o600)
        before=policy.stamp(path);changed=[]
        def later_socket(phase,f,work,action):
            if phase==1 and f[2]==5 and not changed:path.chmod(0o755);changed.append(True)
        try:
            code,data,_=run(request(value("socket",path,True)),"observed",later_socket)
            assert changed and code==0 and decode(data)==dict(ok=True,value=dict(stamp=before))
            controls.append(dict(kind="original-point-in-time-socket-stamp",stamp=before))
        finally:s.close()
        # HIA raw admission is atomic. This private wire permits only the
        # bounded paths already admitted by Profile::absolute.
        wire=request(value("directory",directory));malformed=[b"",b"HPODQ001",b"X"+wire[1:]]
        for at,v in ((8,3),(16,1<<32),(24,(1<<64)-1),(32,1),(40,1),(48,1),(56,1)):
            b=bytearray(wire);struct.pack_into("<Q",b,at,v);malformed.append(bytes(b))
        for raw in malformed:
            with bounded.Guarded(256) as out,bounded.Guarded(65536) as work:
                ctypes.memset(out.address,0xa5,256)
                code=bounded.native_call(images["pool_profile_directory"],raw,out,work)
                assert code==0xffffffff and out.read(256)==b"\xa5"*256
                controls.append(dict(kind="malformed-private-frame",source=raw.hex(),code=code))
        for at in (0,8,16,24,32,40,48,56,64,72,96,104,112,120):
            changed=[]
            def perturb(phase,f,work,action):
                if phase==1 and not changed:
                    address=work+256+at
                    ctypes.c_uint64.from_address(address).value^=1;changed.append(True)
            code,data,_=run(wire,"observed",perturb)
            assert code==0xffffffff and not data and changed
            controls.append(dict(kind="acknowledgement-immutable-word",offset=at))
        ENTRY=ctypes.CFUNCTYPE(ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64)
        for returned in (0,143,1<<32,(1<<32)|0xfffffff0,(1<<32)|0xffffffd0,(1<<32)|144):
            broken=ENTRY(lambda *_:returned)
            code,data,_=run(wire,child=ctypes.cast(broken,ctypes.c_void_p).value)
            assert code==0xffffffff and not data
            controls.append(dict(kind="full-u64-child-result",returned=returned))
        for name,image in images.items():
            assert ctypes.string_at(image._address,image._size)==original_images[name]
        tree=base.physical_tree(fixture)
        support.write(a.output/"OBSERVATIONS.json",dict(comparisons=rows,controls=controls,calls=calls,fixtures=tree))
        guard.capture(a.output/"OBSERVATIONS.json")
        assert base.physical_tree(fixture)==tree
        return dict(original_directory_socket_cases=11,additional_original_cases=len(extra),
            original_comparisons=len(rows),controls=len(controls),native_calls=len(calls),
            original_build=original_proof,loader=loader,full_observations=support.pin(guard.capture(a.output/"OBSERVATIONS.json")),
            fixture_terminal_snapshot=tree,all_images_terminal_reread=True,
            original_agent_outer_double_check_not_substituted=True)
    finally:
        for s in held:s.close()
        for image in images.values():image.close()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","rust-toolchain","source","reference","support","primitive-support","original-build-support","output"):
        p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args()
    for name in ("runtime","hepta","cold","rust_toolchain","source","reference","support","primitive_support","original_build_support"):
        setattr(a,name,getattr(a,name).resolve(strict=True))
    a.output=a.output.absolute();a.output.mkdir(mode=0o700);os.umask(0o022)
    temporary=a.output/"tmp";temporary.mkdir(mode=0o700);os.environ["TMPDIR"]=str(temporary)
    began=time.monotonic();raw=a.support.read_bytes()
    assert hashlib.sha256(raw).hexdigest()==SUPPORT_SHA
    support=ModuleType("pool_directory_custody");support.__file__=str(a.support)
    exec(compile(raw,str(a.support),"exec",dont_inherit=True),support.__dict__)
    guard=support.Guard();commands=support.Commands(a.output,guard)
    result=dict(schema="hepta.runtime.pool-profile-directory-native-qualified.v1",status="FAIL",
        complete_profile_qualified=False,agent_lookup_qualified=False,public_pool_qualified=False)
    try:
        assert sys.flags.isolated and not sys.flags.optimize and sys.dont_write_bytecode
        guard.capture(a.support);guard.capture(Path(__file__));guard.capture(Path(sys.executable).resolve(strict=True))
        guard.tree(a.source);guard.tree(a.reference)
        raw=guard.capture(a.primitive_support);assert support.pin(raw)["sha256"]==PRIMITIVE_SHA
        base=support.module("pool_directory_primitive_support",a.primitive_support,raw)
        compiler,receipt,relation=constructor(base,a,support,guard,commands)
        qualified=qualify(a,base,support,guard,commands,receipt)
        support.write(a.output/"COMMANDS.json",commands.rows)
        assert json.loads(guard.capture(a.output/"COMMANDS.json"))==commands.rows
        compiler._recheck();guard.recheck()
        result.update(qualified,status="PASS",construction=receipt,constructor_relation=relation,
            inputs=guard.identities(),all_inputs_terminal_reread=True)
    except BaseException:
        result["traceback"]=traceback.format_exc();raise
    finally:
        result["elapsed_seconds"]=time.monotonic()-began
        support.write(a.output/"RESULT.json",result)
        print(json.dumps(dict(status=result["status"],elapsed=result["elapsed_seconds"])),flush=True)
if __name__=="__main__":
    sys.dont_write_bytecode=True
    main()
