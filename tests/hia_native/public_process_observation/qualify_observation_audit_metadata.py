#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Qualify the real retained pump's shared HIA metadata connection."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
from types import ModuleType,SimpleNamespace

PREFIX="authoring/public_process_v1/"
FAULTS=("success-with-errno","zero-error-failure","out-of-range-error","failure-with-stat-prefix",
        "impossible-NUL-kind","reserved-output","high-HIA-return-bits","resource","short-child-output")
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def encoded(value):return (json.dumps(value,sort_keys=True,indent=2)+"\n").encode()
def bind(library,name,args,result):
    function=getattr(library,name);function.argtypes=args;function.restype=result;return function
def support(path):
    module=ModuleType("audit_metadata_connection_support")
    exec(compile(path.read_bytes(),str(path),"exec"),module.__dict__);return module
def library_build(args,construction):
    assembly=args.native/construction["assembly"]
    observer=Path(__file__).with_name("audit_metadata_test_observer.c")
    library=args.output/"observed-metadata-connection.so"
    command=["cc","-shared","-fPIC","-pthread","-std=c11","-O2","-Wall","-Wextra","-Werror",
        "-DHIA_OBSERVATION_AUDIT_OBSERVED","-Wl,-z,noexecstack,-Bsymbolic,--no-undefined",
        "-I"+str(args.runtime/PREFIX),"-o",str(library),str(assembly),str(observer),
        *(str(args.runtime/(PREFIX+name)) for name in ("observation_audit_worker_carrier.c",
           "observation_audit_mkdir_carrier.c","statx_metadata_carrier.c")),
        "-L"+str(args.native),"-Wl,-rpath,"+str(args.native),"-lhia-statx-availability"]
    with (args.output/"build.log").open("xb") as log:
        subprocess.run(command,check=True,stdout=log,stderr=subprocess.STDOUT)
    proof={"test_only":True,"assembly_unchanged":pin(assembly.read_bytes()),
        "observer":pin(observer.read_bytes()),"library":pin(library.read_bytes()),"command":command,
        "same_production_common_library":pin((args.native/construction["common_library"]).read_bytes()),
        "availability_translation_units":1,"production_sources_unchanged":True}
    (args.output/"OBSERVED_CONSTRUCTION.json").write_bytes(encoded(proof))
    return library,proof
def prepared(module,root,line):
    raw=bytearray(module.frozen(root,line));raw[:8]=b"HPOAQ002";struct.pack_into("<Q",raw,40,1)
    return bytes(raw)
def observe(runtime):
    function=bind(runtime.lib,"hia_test_metadata_log",[ctypes.c_void_p,ctypes.c_uint64],ctypes.c_uint64)
    output=ctypes.create_string_buffer(32768);size=function(output,len(output));assert size<=len(output) and size%32==0
    return [list(row) for row in struct.iter_unpack("<4Q",output.raw[:size])]
def cache(runtime):
    function=bind(runtime.common,"hia_runtime_statx_load",[ctypes.c_void_p,ctypes.POINTER(ctypes.c_uint64)],ctypes.c_int)
    value=ctypes.c_uint64(99);assert function(runtime.global_cell(),ctypes.byref(value))==0;return value.value
def line(module,images,job):
    return module.completion(images["completion"],1,"installed-host",job,1,1796390045123)
def no_prefix(root):
    path=root/"audit/events.jsonl"
    assert not path.exists() or path.read_bytes()==b"",str(path)

def child(args,module,construction,images):
    common=args.native/construction["common_library"]
    initial=len(os.listdir('/proc/self/fd'));runtime=module.Runtime(args.library,common,images,False)
    rows=[]
    try:
        assert cache(runtime)==0
        for index in range(2):
            root=args.output/("actual-"+str(index));root.mkdir()
            # Its audit child does not yet exist: create_dir_all succeeds on
            # mkdir itself, so this worker's first statx belongs to append.
            payload=line(module,images,"original-job-"+str(index))
            request=runtime.begin(root,payload);recorded,trace=runtime.finish(request)
            expected=args.child!="unknown-eacces"
            assert recorded==expected,(args.child,index,trace)
            if expected:assert (root/"audit/events.jsonl").read_bytes()==payload
            else:no_prefix(root)
            state=cache(runtime);assert state==(2 if args.child=="unavailable" else 1)
            rows.append({"recorded":recorded,"trace":trace,"shared_availability":state})
        effects=observe(runtime);metadata=[row for row in effects if row[0]==2]
        assert metadata and {row[1] for row in metadata}=={row["trace"]["worker_tid"] for row in rows}
        if args.child=="unavailable":assert any(row[3] in (3,4) for row in metadata)
        if args.child=="unknown-eacces":
            grouped=[[row[3] for row in metadata if row[1]==item["trace"]["worker_tid"]] for item in rows]
            assert grouped==[[5,1,5,2,6],[5,1,5]],grouped
        result={"status":"PASS","case":args.child,"rows":rows,"actual_HIA_effects":effects,
            "actual_compiled_metadata_image":construction["components"]["metadata"]["image_identity"],
            "syscall_faults_injected_by_strace":args.child!="normal"}
    finally:runtime.close()
    assert len(os.listdir('/proc/self/fd'))==initial
    return result

def negative_and_binding(args,module,construction,images,library):
    common=args.native/construction["common_library"];rows=[];initial=len(os.listdir('/proc/self/fd'))
    runtime=module.Runtime(library,common,images,False)
    try:
        before=ctypes.string_at(runtime.owner,512)
        for name,metadata,cell in (("missing-image",None,runtime.global_cell()),
             ("foreign-cell",images["metadata"]._address,ctypes.addressof(ctypes.create_string_buffer(8))),
             ("different-bound-image",images["sha"]._address,runtime.global_cell())):
            capabilities=module.ImageSet(*(images[x]._address for x in ("worker","prepare","mkdir")),metadata)
            assert not runtime.new(ctypes.byref(capabilities),runtime.owner,cell),name
            assert ctypes.string_at(runtime.owner,512)==before,name
            rows.append({"case":name,"owner_unchanged":True})
        again=runtime.new(ctypes.byref(runtime.capabilities),runtime.owner,runtime.global_cell())
        assert again and runtime.free(again)==0 and ctypes.string_at(runtime.owner,512)==before
        rows.append({"case":"same-idle-binding-idempotent","owner_unchanged":True})
        pointer=ctypes.c_void_p;number=ctypes.c_uint64
        invoke=bind(runtime.lib,"jobs_audit_invoke",[pointer,pointer,number],number)
        pending=bind(runtime.lib,"jobs_audit_pending_token",[pointer],number)
        resume=bind(runtime.lib,"jobs_audit_resume",[pointer,number,number],number)
        release=bind(runtime.lib,"jobs_audit_release",[pointer],ctypes.c_int64)
        root=args.output/"real-busy-binding";(root/"audit").mkdir(parents=True)
        payload=line(module,images,"busy-owner");wire=prepared(module,root,payload);input_buffer=ctypes.create_string_buffer(wire)
        code=invoke(runtime.owner,input_buffer,len(wire));assert code==module.WAIT
        token=pending(runtime.owner);assert token
        before=ctypes.string_at(runtime.owner,512)
        assert not runtime.new(ctypes.byref(runtime.capabilities),runtime.owner,runtime.global_cell())
        assert ctypes.string_at(runtime.owner,512)==before and pending(runtime.owner)==token
        returns=[code]
        while code==module.WAIT:
            assert len(returns)<4
            code=resume(runtime.owner,pending(runtime.owner),2);returns.append(code)
        assert code==32 and release(runtime.owner)==0
        assert (root/"audit/events.jsonl").read_bytes()==payload
        rows.append({"case":"busy-real-continuation-binding-refuses","owner_unchanged":True,"actual_returns":returns})
        aux=ctypes.CDLL(None).getauxval;aux.argtypes=[ctypes.c_ulong];aux.restype=ctypes.c_ulong
        unbound=runtime.create(*(images[x]._address for x in ("append","canonical","sha","namespace","errno")),aux(23))
        assert unbound>0
        root=args.output/"unbound-actual-pump";(root/"audit").mkdir(parents=True)
        wire=prepared(module,root,line(module,images,"unbound"));input_buffer=ctypes.create_string_buffer(wire)
        try:
            assert invoke(unbound,input_buffer,len(wire))==0xfffffff9
            no_prefix(root)
        finally:assert runtime.destroy(unbound)==0
        rows.append({"case":"unbound-pump-refuses-without-raw-fallback"})
    finally:runtime.close()
    # Each malformed child executes the real compiled HIA image first. Only
    # its terminal reply is changed by the separately linked fixture.
    for mode,name in enumerate(FAULTS,1):
        test=ctypes.CDLL(str(library))
        configure=bind(test,"hia_test_metadata_configure",[ctypes.c_void_p,ctypes.c_uint64],ctypes.c_int)
        assert configure(images["metadata"]._address,mode)==0
        proxy=dict(images);proxy["metadata"]=SimpleNamespace(_address=ctypes.cast(test.hia_test_metadata_image,ctypes.c_void_p).value)
        runtime=module.Runtime(library,common,proxy,False)
        try:
            root=args.output/("negative-"+name);root.mkdir()
            request=runtime.begin(root,line(module,images,name));recorded,trace=runtime.finish(request)
            assert not recorded;no_prefix(root)
            rows.append({"case":name,"recorded":recorded,"trace":trace,"actual_parent_cleanup":True})
        finally:runtime.close()
    assert len(os.listdir('/proc/self/fd'))==initial
    return rows

def generic_scope(args,construction):
    raw=args.generic_qualification.read_bytes();report=json.loads(raw)
    previous_raw=(args.generic_native/"CONSTRUCTION.json").read_bytes();previous=json.loads(previous_raw)
    assert report["schema"]=="hepta.runtime.shared-statx-metadata-qualification.v1" and report["status"]=="PASS"
    assert report["actual_original_functions_and_native_image_executed"] and report["terminal_sources_and_inputs_unchanged"]
    assert report["construction"]==pin(previous_raw)
    paths=[PREFIX+name for name in ("statx_metadata.pseudo","author_statx_metadata.py",
        "statx_metadata_carrier.c","statx_metadata_carrier.h","statx_availability_carrier.c",
        "statx_availability_carrier.h","borrowed_bytes_carrier.h",
        "staged/public_process_statx_metadata_v1.hepta","staged/public_process_statx_metadata_v1_composition.json")]
    for name in paths:
        assert pin((args.runtime/name).read_bytes())==previous["sources"][name]==construction["sources"][name]
    for field in ("source","image_identity"):
        assert previous["components"]["metadata"][field]==construction["components"]["metadata"][field]
    return {"qualification":pin(raw),"original_construction":pin(previous_raw),"nine_source_members_unchanged":paths,
            "original_cases":{"scripted":len(report["scripted"]),
             "production_files":len(report["production_files"])+len(report["production_forced_fallback_files"]),
             "raw_controls":len(report["raw_controls"])}}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","native","generic-qualification","generic-native","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    parser.add_argument("--child",choices=("normal","unavailable","unknown-eacces"))
    parser.add_argument("--library",type=Path)
    args=parser.parse_args();args.output=args.output.absolute();args.output.mkdir()
    qualifier=Path(__file__).with_name("qualify_observation_audit_worker.py")
    module=support(qualifier)
    own={p:p.read_bytes() for p in (Path(__file__),qualifier,Path(__file__).with_name("audit_metadata_test_observer.c"),
                                  args.generic_qualification,args.generic_native/"CONSTRUCTION.json")}
    compiler,construction,images,captured,retained=module.admission(args.runtime,args.hepta,args.cold,args.native,args.output)
    try:
        generic=generic_scope(args,construction)
        if args.child:
            result=child(args,module,construction,images)
        else:
            library,proof=library_build(args,construction)
            controls=negative_and_binding(args,module,construction,images,library)
            cases=[]
            for name in ("normal","unavailable","unknown-eacces"):
                target=args.output/("physical-"+name);trace=args.output/(name+".strace")
                command=["strace","-f","-yy","-s","256","-e","trace=statx,fstat,newfstatat","-o",str(trace)]
                if name!="normal":command += ["-e","inject=statx:error="+("ENOSYS:when=1+" if name=="unavailable" else "EACCES:when=1")]
                command += [sys.executable,"-I","-B",str(Path(__file__)),"--child",name,"--library",str(library)]
                for key in ("runtime","hepta","cold","native","generic_qualification","generic_native"):
                    command += ["--"+key.replace("_","-"),str(getattr(args,key))]
                command += ["--output",str(target)]
                with (args.output/(name+".stdout")).open("xb") as stdout,(args.output/(name+".stderr")).open("xb") as stderr:
                    subprocess.run(command,check=True,stdout=stdout,stderr=stderr,timeout=120)
                raw=(target/"RESULT.json").read_bytes();child_result=json.loads(raw);assert child_result["status"]=="PASS"
                trace_raw=trace.read_bytes();statx=[line.decode() for line in trace_raw.splitlines() if b"statx(" in line]
                assert statx
                if name=="unavailable":assert len(statx)==2 and all("ENOSYS" in line and "INJECTED" in line for line in statx),statx
                elif name=="unknown-eacces":
                    assert len(statx)==3 and sum("EACCES" in line and "INJECTED" in line for line in statx)==2
                    assert sum("EFAULT" in line and "NULL" in line for line in statx)==1,statx
                else:assert all("INJECTED" not in line for line in statx)
                cases.append({"case":name,"qualification":pin(raw),"syscall_trace":pin(trace_raw),
                    "statx_calls":statx,"argv":command})
            result={"schema":"hepta.runtime.retained-audit-metadata-qualification.v1","status":"PASS",
                "binding_and_child_controls":controls,"physical":cases,"generic_metadata_scope":generic,
                "test_only_carrier":proof,"construction":pin((args.native/"CONSTRUCTION.json").read_bytes()),
                "actual_shared_cache_and_native_child_executed":True,"public_route_qualified":False}
        compiler._recheck()
        assert all((args.runtime/name).read_bytes()==raw for name,raw in captured.items())
        assert all(path.read_bytes()==raw for path,raw in retained.items())
        assert all(path.read_bytes()==raw for path,raw in own.items())
        result["terminal_sources_and_inputs_unchanged"]=True
        result["qualification_sources"]={str(path):pin(raw) for path,raw in own.items()}
        (args.output/"RESULT.json").write_bytes(encoded(result))
        print(json.dumps({"status":"PASS","case":args.child,"controls":len(result.get("binding_and_child_controls",[])),
            "physical":len(result.get("physical",[]))}),flush=True)
    finally:
        for image in images.values():image.close()
if __name__=="__main__":main()
