#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare fixed original spawn exceptions with the physical HIA process owner."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import signal
import struct
import subprocess
import sys
import time
import traceback

HERE=Path(__file__).resolve().parent
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def write(path,value):path.write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")
def parse(raw):
    lines=raw.decode().splitlines();result={};left=[]
    for line in lines:
        parts=line.split("\t")
        if parts[0]=="RESULT":
            assert "result" not in result
            if parts[1]=="output":result["result"]=dict(type="output",status=int(parts[2]),stdout=parts[3],stderr=parts[4])
            else:result["result"]=dict(type="error",kind=parts[2],errno=int(parts[3]) if parts[3] else None,message=bytes.fromhex(parts[4]).decode())
        elif parts[0]=="SHUTDOWN":
            assert "shutdown" not in result
            result["shutdown"]=dict(type="ok") if parts[1]=="ok" else dict(type="error",kind=parts[2],message=bytes.fromhex(parts[3]).decode())
        elif parts[0]=="LEFTOVER":left.append([int(p) for p in parts[1:]])
        elif parts[0]=="SIGNAL":
            assert "sigpipe_blocked" not in result
            result["sigpipe_blocked"]=int(parts[1])
        else:raise AssertionError(line)
    assert set(result)=={"result","shutdown","sigpipe_blocked"},lines
    result["external_cleanup"]=left
    return result

def worker(args):
    from qualify_helper_process import Native,Limits,PTR,U64,View,sealed
    assert os.getuid()!=0
    args.carrier="production";native=Native(args)
    signal.pthread_sigmask(signal.SIG_BLOCK if args.blocked else signal.SIG_UNBLOCK,{signal.SIGPIPE})
    assert (signal.SIGPIPE in signal.pthread_sigmask(signal.SIG_BLOCK,set()))==args.blocked
    print("SIGNAL\t"+str(int(args.blocked)))
    image=sealed(b"#!/hia-helper-definitely-absent-interpreter\n","hia-test-image")
    owner=native.registry();request=None
    try:
        request,_=native.start(owner,image,b"",Limits(32,1,65536,2,0));value=native.complete(request)
        if value["kind"]==0:print("RESULT\toutput\t"+str(value["status"])+"\t"+value["stdout"].hex()+"\t"+value["stderr"].hex())
        else:
            kind="Other" if value["kind"]==2 else {2:"NotFound",4:"Interrupted",5:"Uncategorized",10:"Uncategorized"}.get(value["errno"])
            assert kind,(value["kind"],value["errno"])
            number=str(value["errno"]) if value["kind"]==1 else ""
            print("RESULT\terror\t"+kind+"\t"+number+"\t"+value["message"].encode().hex())
        output=ctypes.create_string_buffer(1024);used=U64()
        assert native.lib.runtime_helper_shutdown(owner,ctypes.addressof(output),len(output),ctypes.byref(used))==64
        raw=output.raw[:used.value]
        kind=struct.unpack_from("<Q",raw,8)[0]
        if kind==0:print("SHUTDOWN\tok")
        else:
            assert kind==2
            print("SHUTDOWN\terror\tOther\t"+raw[64:].hex())
        while True:
            try:pid,status=os.waitpid(-1,os.WNOHANG)
            except ChildProcessError:break
            assert pid>0,"HIA owner left a running child"
            print("LEFTOVER\t"+str(pid)+"\t"+str(status))
    finally:
        if request:native.drop(request)
        native.free(owner);os.close(image)
        native.inputs.recheck()

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","build"):parser.add_argument("--"+name,type=Path,required=True)
    parser.add_argument("--original-qualification",type=Path)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--worker",action="store_true")
    parser.add_argument("--blocked",action="store_true")
    parser.add_argument("--oracle-only",action="store_true")
    args=parser.parse_args();args.runtime=args.runtime.resolve(strict=True);args.build=args.build.resolve(strict=True)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));os.umask(0o077)
    sys.path.insert(0,str(args.runtime/"tests/hia_native/public_process_observation"))
    if args.worker:worker(args);return
    from qualify_helper_process import authority,run,InputGuard,NativeInputs,rust_context
    assert args.output and args.original_qualification and os.getuid()!=0
    args.output=args.output.absolute();args.output.mkdir()
    sources={p.name:p.read_bytes() for p in (Path(__file__),HERE/"helper_process_spawn_probe.rs",HERE/"helper_process_spawn_interpose.c")}
    assert all((args.runtime/"tests/hia_native/public_process_observation"/name).read_bytes()==raw for name,raw in sources.items())
    inputs=InputGuard()
    for name,raw in sources.items():inputs.capture(HERE/name,pin(raw))
    qualifier=inputs.capture(HERE/"qualify_helper_process.py")
    author,original=authority(args.runtime)
    for name,raw in original.items():inputs.capture(args.runtime/name,pin(raw))
    native_inputs=None if args.oracle_only else NativeInputs(args)
    try:
        qualified=args.original_qualification.resolve(strict=True)
        previous=inputs.capture(qualified/"RESULT.json");metadata=json.loads(previous)
        assert metadata["status"]=="PASS" and metadata["original_cases"]==9
        assert metadata["source_identities"]=={name:pin(raw) for name,raw in original.items()}
        assert metadata["all_inputs_terminal_reread"] is True
        assert metadata["qualification_source"]==pin(qualifier)
        inputs.capture(args.runtime/"Cargo.toml",metadata["runtime_manifest"])
        inputs.capture(args.runtime/"Cargo.lock",metadata["runtime_lock"])
        root=args.output/"oracle";source=root/"src";source.mkdir(parents=True)
        for name,expected in (("Cargo.toml",metadata["oracle_manifest"]),("Cargo.lock",metadata["derived_lock"])):
            raw=inputs.capture(qualified/"oracle"/name,expected)
            (root/name).write_bytes(raw);inputs.capture(root/name,expected)
        lock=inputs.raw[(root/"Cargo.lock").absolute()]
        for name in ("hia_helper_process.rs","hia_helper_process_tests.rs"):
            (source/name).write_bytes(original["src/mcp/"+name])
            inputs.capture(source/name,pin(original["src/mcp/"+name]))
        (source/"main.rs").write_bytes(sources["helper_process_spawn_probe.rs"])
        inputs.capture(source/"main.rs",pin(sources["helper_process_spawn_probe.rs"]))
        toolchain=rust_context(args,inputs,author,root);rust=toolchain["rust"]
        assert rust==metadata["rust_version"]
        for key in ("rustc_path","rustc_identity","cargo_path","cargo_identity"):
            assert toolchain["report"][key]==metadata["actual_rust_toolchain"][key]
        build=run([toolchain["cargo"],"build","--manifest-path",root/"Cargo.toml","--locked","--offline","--message-format=json"],args.output,"original-build",300,env=toolchain["environment"],cwd=root)
        inputs.process(build)
        artifacts=[json.loads(line) for line in (args.output/"original-build.stdout").read_text().splitlines()]
        executable=[Path(row["executable"]) for row in artifacts if row.get("reason")=="compiler-artifact" and row.get("executable")]
        assert len(executable)==1 and (root/"Cargo.lock").read_bytes()==lock
        original_executable=inputs.capture(executable[0])
        library=args.output/"spawn-observer.so"
        observer_build=run(["cc","-shared","-fPIC","-std=c11","-O2","-Wall","-Wextra","-Werror","-o",library,HERE/"helper_process_spawn_interpose.c","-ldl"],args.output,"observer-build",120)
        inputs.process(observer_build);observer_library=inputs.capture(library)
        cases=[(name,False) for name in ("baseline","recv-eintr","recv-eio","recv-short","wait-eintr","wait-echild","write-eintr","write-eio","write-short","write-zero","write-pipe")]+[("write-pipe",True),("write-signal",False),("write-signal",True)]
        rows=[]
        for case,blocked in cases:
            label=case+("-blocked" if blocked else "");row=dict(name=label,case=case,sigpipe_blocked=blocked)
            modes=("original",) if args.oracle_only else ("original","native")
            for mode in modes:
                path=args.output/(label+"-"+mode+".trace")
                env=dict(os.environ,LD_PRELOAD=str(library),HIA_HELPER_SPAWN_CASE=case,HIA_HELPER_SPAWN_TRACE=str(path))
                if mode=="original":argv=[str(executable[0])]+(["blocked"] if blocked else [])
                else:argv=[sys.executable,"-I","-B",str(Path(__file__)),"--worker","--runtime",str(args.runtime),"--build",str(args.build)]+(["--blocked"] if blocked else [])
                call=run(argv,args.output,label+"-"+mode,8,env=env)
                inputs.process(call)
                result=parse((args.output/(label+"-"+mode+".stdout")).read_bytes())
                assert result["sigpipe_blocked"]==int(blocked)
                trace=inputs.capture(path);assert trace and len(trace)%56==0
                events=[dict(zip(("tag","pid","tid","fd","arg","result","errno"),struct.unpack_from("<5Q2q",trace,at))) for at in range(0,len(trace),56)]
                assert sum(event["tag"]==1 for event in events)==1
                assert sum(event["tag"]==2 for event in events)==1
                signals=[event for event in events if event["tag"]==8]
                assert len(signals)==1 and bool(signals[0]["arg"]&(1<<(signal.SIGPIPE-1)))==blocked
                assert signals[0]["result"]==0,signals
                if case=="write-signal":
                    assert sum(event["tag"]==10 for event in events)==1
                    assert sum(event["tag"]==11 for event in events)==int(blocked)
                    assert result["result"]["type"]=="output" and result["result"]["status"]==(134 if blocked else 13)
                assert not result["external_cleanup"],result
                row[mode]=dict(call=call,result=result,trace_identity=pin(trace),events=events)
            if not args.oracle_only:assert row["original"]["result"]==row["native"]["result"],row
            rows.append(row)
            print(json.dumps(dict(case=label,status="ORIGINAL_OBSERVED" if args.oracle_only else "PASS",result=row["original"]["result"])),flush=True)
        assert all((args.runtime/name).read_bytes()==raw for name,raw in original.items())
        assert all((HERE/name).read_bytes()==raw for name,raw in sources.items())
        inputs.recheck()
        if native_inputs:native_inputs.recheck()
        write(args.output/"RESULT.json",dict(status="ORIGINAL_OBSERVED" if args.oracle_only else "PASS",
            schema="hepta.runtime.helper-spawn-qualification.v1",cases=rows,case_count=len(rows),
            sources={name:pin(raw) for name,raw in sources.items()},original_source_identities={name:pin(raw) for name,raw in original.items()},
            original_qualification=pin(previous),original_complete_module_unchanged=True,original_nine_tests_unchanged=True,
            rust_version=rust,actual_rust_toolchain=toolchain["report"],
            rust_standard_sources=author.AUTHORITIES["rust_std"],original_build=build,
            original_executable=pin(original_executable),oracle_manifest=metadata["oracle_manifest"],derived_lock=pin(lock),
            observer_build=observer_build,observer_library=pin(observer_library),uid=os.getuid(),gid=os.getgid(),
            qualification_inputs=inputs.identities(),
            absent_qualification_inputs=sorted(map(str,inputs.missing)),
            native_inputs=native_inputs.report() if native_inputs else None,all_inputs_terminal_reread=True,
            signal_mask_inherited=True,public_route_qualified=False))
    except BaseException as error:
        write(args.output/"FAILURE.json",dict(status="FAIL",type=type(error).__name__,message=str(error),traceback=traceback.format_exc()))
        raise
if __name__=="__main__":main()
