#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Qualify the new native helper carrier with the complete original HIA gate."""
import argparse
import ast
import ctypes
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import struct
import subprocess
import sys
import threading
import time
import traceback
from types import ModuleType

PREFIX="authoring/public_process_v1/"
TESTS="tests/hia_native/public_process_observation/"
ORIGINAL="54da58af915dae0e3dd3b3020d991df2df67765111f32fd097c48761ccb49b14"
COMPILER="9855d8deb83301fd6486addfd21469c30e7af268048ad5610a69c9c6c8910576"
NAMES=("registry_new","registry_free","snapshot","freeze","start","poll","result","cancel","drop","shutdown")

def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def write(path,value):path.write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")

def selected(raw,name,kind):
    nodes=[n for n in ast.parse(raw).body if isinstance(n,kind) and n.name==name]
    assert len(nodes)==1 and not nodes[0].decorator_list
    n=nodes[0];return b"".join(raw.splitlines(keepends=True)[n.lineno-1:n.end_lineno])

class Build:
    def __init__(self,args,guard):
        self.args=args;self.guard=guard;self.rows=[];self.tools={};self.selections={}
        self.path=os.environ.get("PATH")
        for name in ("as","ld","readelf","nm","objdump"):
            chosen=shutil.which(name);assert chosen is not None
            real=Path(chosen).resolve(strict=True);raw=guard.capture(real)
            self.tools[name]=real;self.selections[name]=dict(selected=chosen,resolved=str(real),identity=pin(raw))
    def run(self,label,argv):
        start=time.monotonic_ns();p=self.args.output/(label+".stdout");q=self.args.output/(label+".stderr")
        with p.open("xb") as out,q.open("xb") as err:
            result=subprocess.run(list(map(str,argv)),stdout=out,stderr=err,stdin=subprocess.DEVNULL,timeout=120)
        row=dict(argv=list(map(str,argv)),timeout_seconds=120,exit_code=result.returncode,
            elapsed_ns=time.monotonic_ns()-start,stdout=dict(path=str(p),identity=pin(self.guard.capture(p))),
            stderr=dict(path=str(q),identity=pin(self.guard.capture(q))))
        self.rows.append(row);assert result.returncode==0,(label,row)
        return p.read_bytes()
    def recheck(self):
        assert os.environ.get("PATH")==self.path
        for name,row in self.selections.items():
            assert shutil.which(name)==row["selected"] and str(Path(row["selected"]).resolve(strict=True))==row["resolved"]
        self.guard.recheck()

def construct(args,guard,build):
    assembly=args.runtime/(PREFIX+"helper_process_native_bridge.S")
    header=args.runtime/(PREFIX+"helper_process_native_bridge.h")
    raw=guard.capture(assembly);guard.capture(header)
    obj=args.output/"helper-native.o"
    build.run("assemble-native",[build.tools["as"],"--64","-o",obj,assembly]);guard.capture(obj)
    elf=args.output/"helper-native.elf"
    build.run("link-native",[build.tools["ld"],"-nostdlib","-static","--no-dynamic-linker","-z","noexecstack",
        "-e","runtime_helper_registry_new_native","-Ttext=0x100000","-o",elf,obj])
    binary=guard.capture(elf)
    headers=build.run("native-program-headers",[build.tools["readelf"],"-lW",elf])
    dynamic=build.run("native-dynamic",[build.tools["readelf"],"-dW",elf])
    relocs=build.run("native-relocations",[build.tools["readelf"],"-rW",elf])
    build.run("native-sections",[build.tools["readelf"],"-SW",elf])
    build.run("native-symbols",[build.tools["nm"],"-an",elf])
    assert b"INTERP" not in headers and b"RWE" not in headers and b"GNU_STACK" in headers
    assert b"There is no dynamic section" in dynamic and b"There are no relocations" in relocs
    offset=struct.unpack_from("<Q",binary,40)[0];size,count,names=struct.unpack_from("<HHH",binary,58)
    sections=[struct.unpack_from("<IIQQQQIIQQ",binary,offset+i*size) for i in range(count)]
    strings=binary[sections[names][4]:sections[names][4]+sections[names][5]]
    allocated=[(strings[e[0]:].split(b"\0",1)[0].decode(),e[2],e[5]) for e in sections if e[2]&2 and e[5]]
    assert len(allocated)==1 and allocated[0][0]==".text" and allocated[0][1]==6,allocated
    exports=args.output/"test-private-exports.S"
    text=".intel_syntax noprefix\n.section .text\n"
    for name in NAMES:
        text+=".globl runtime_helper_"+name+"\n.type runtime_helper_"+name+",@function\nruntime_helper_"+name+":\n jmp runtime_helper_"+name+"_native\n"
    text+='.section .note.GNU-stack,"",@progbits\n'
    exports.write_text(text);guard.capture(exports)
    eo=args.output/"test-private-exports.o"
    build.run("assemble-private-exports",[build.tools["as"],"--64","-o",eo,exports]);guard.capture(eo)
    test_objects=[obj,eo]
    observed_proof=None
    if args.observed:
        observed=args.output/"helper-native-observed.o"
        build.run("assemble-observed",[build.tools["as"],"--64","--defsym","HIA_HELPER_NATIVE_OBSERVED=1",
            "-o",observed,assembly]);guard.capture(observed)
        source=args.runtime/(TESTS+"helper_process_native_observer.c");observer_raw=guard.capture(source)
        chosen=shutil.which("cc");assert chosen is not None
        cc=Path(chosen).resolve(strict=True)
        build.tools["cc"]=cc;build.selections["cc"]=dict(selected=chosen,resolved=str(cc),identity=pin(guard.capture(cc)))
        observer=args.output/"helper-native-observer.o"
        build.run("compile-observer-transport",[cc,"-std=c11","-O2","-g0","-fPIC","-ffreestanding","-fno-builtin",
            "-fno-stack-protector","-fno-unwind-tables","-fno-asynchronous-unwind-tables",
            "-Wall","-Wextra","-Werror","-c",source,"-o",observer]);guard.capture(observer)
        undefined=build.run("observer-undefined",[build.tools["nm"],"-u",observer])
        symbols={line.split()[-1].decode() for line in undefined.splitlines()}
        assert symbols<={"runtime_helper_observe_native","_GLOBAL_OFFSET_TABLE_"},symbols
        test_objects=[observed,observer,eo]
        observed_proof=dict(source=pin(observer_raw),undefined_symbols=sorted(symbols),
            test_only=True,actual_worker_waits_for_original_callback=True,
            callback_executes_on_separate_test_owned_Python_thread=True,
            production_worker_never_calls_Python_or_libc=True)
    library=args.output/"helper-native-test.so"
    build.run("link-private-test-library",[build.tools["ld"],"-shared","-Bsymbolic","-z","defs","-z","noexecstack","-o",library,*test_objects])
    library_raw=guard.capture(library)
    dynamic=build.run("test-library-dynamic",[build.tools["readelf"],"-dW",library])
    assert b"NEEDED" not in dynamic
    proof=dict(source=pin(raw),production_elf=dict(path=str(elf),identity=pin(binary)),
        production_nonempty_allocated_sections=allocated,production_has_no_libc_TLS_static_storage=True,
        private_test_exports=NAMES,test_library=dict(path=str(library),identity=pin(library_raw)),
        hidden_native_production_API=True,actual_installed_helper_registry_qualified=False,
        whole_public_execution_graph_qualified=False,observed_transport=observed_proof)
    return library,proof

class ObserverDispatcher:
    """Private test callback execution; the original callback is unchanged."""
    class View(ctypes.Structure):
        _fields_=[(name,ctypes.c_void_p) for name in ("ticket","callback","context","event")]
    def __init__(self,library,original):
        self.library=ctypes.CDLL(str(library));self.original=original
        self.errors=[];self.count=0;self.native_tid=None;self.ready=threading.Event()
        self.library.test_helper_observer_take.argtypes=[ctypes.POINTER(self.View)]
        self.library.test_helper_observer_take.restype=ctypes.c_uint32
        self.library.test_helper_observer_complete.argtypes=[ctypes.c_void_p,ctypes.c_int]
        self.library.test_helper_observer_complete.restype=ctypes.c_uint32
        for name in ("stop","release"):
            fn=getattr(self.library,"test_helper_observer_"+name)
            fn.argtypes=[];fn.restype=ctypes.c_uint32
        self.thread=threading.Thread(target=self.run,name="hia-test-effect-observer",daemon=True)
        self.thread.start();assert self.ready.wait(5)
    def run(self):
        self.native_tid=threading.get_native_id();self.ready.set()
        while True:
            item=self.View();code=self.library.test_helper_observer_take(ctypes.byref(item))
            if code==0:return
            assert code==1 and item.ticket and item.callback and item.event
            result=-1
            try:
                callback=self.original.OBSERVER(item.callback)
                result=callback(item.context,ctypes.cast(item.event,ctypes.POINTER(self.original.Effect)))
                self.count+=1
            except BaseException:self.errors.append(traceback.format_exc())
            assert self.library.test_helper_observer_complete(item.ticket,result)==0
    def close(self):
        assert self.library.test_helper_observer_stop()==0
        self.thread.join(5);assert not self.thread.is_alive() and not self.errors
        assert self.library.test_helper_observer_release()==0
        return dict(callbacks=self.count,observer_native_tid=self.native_tid,
            original_callbacks_unchanged=True,all_pending_tickets_completed=True,
            test_thread_joined=True,test_bindings_unmapped=True)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","build","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    parser.add_argument("--observed",action="store_true")
    args=parser.parse_args()
    for name in ("runtime","hepta","cold","build"):
        setattr(args,name,getattr(args,name).resolve(strict=True))
    args.output=args.output.absolute();args.output.mkdir()
    args.carrier="observed" if args.observed else "production";args.mode="native"
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));os.umask(0o077)
    result=dict(schema="hepta.runtime.helper-native-carrier-qualification.v1",status="FAIL")
    try:
        for name in ("LD_PRELOAD","LD_AUDIT","LD_LIBRARY_PATH"):
            assert not os.environ.get(name),name
        path=args.runtime/(TESTS+"qualify_helper_process.py");raw=path.read_bytes()
        assert pin(raw)["sha256"]==ORIGINAL
        original=ModuleType("original_helper_native_qualification");original.__file__=str(path)
        exec(compile(raw,str(path),"exec"),original.__dict__)
        guard=original.InputGuard();guard.capture(path,pin(raw));guard.capture(Path(__file__))
        assert Path(__file__).read_bytes()==guard.capture(args.runtime/(TESTS+Path(__file__).name))
        admitted=original.NativeInputs(args)
        compiler_path=args.runtime/"scripts/public_hia_service_compiler.py"
        compiler_raw=guard.capture(compiler_path);assert pin(compiler_raw)["sha256"]==COMPILER
        sys.path.insert(0,str(args.runtime/"scripts"))
        from public_hia_service_compiler import CurrentServiceCompiler
        (args.output/"full-compiler-readback").mkdir()
        compiler=CurrentServiceCompiler(args.runtime,args.hepta,args.cold,args.output/"full-compiler-readback")
        current_path=args.output/"full-compiler-readback/COMPILER_ADMISSION.json"
        current=guard.capture(current_path);assert json.loads(current)==compiler.authority
        original_admission=json.loads(admitted.guard.capture(args.build/"COMPILER_ADMISSION.json"))
        for field in ("source_identity","compiler","profile"):
            assert original_admission[field]==compiler.authority[field]
        build=Build(args,guard);library,construction=construct(args,guard,build)
        body=selected(raw,"Native",ast.ClassDef)
        before=b'        self.library_identity=item["identity"];self.lib=ctypes.CDLL(str(path))\n'
        after=b'        self.library_identity=helper_native_library_identity;self.lib=ctypes.CDLL(str(helper_native_library))\n'
        assert body.count(before)==1 and after not in body
        changed=body.replace(before,after);assert changed.replace(after,before)==body
        code=args.output/"original-native-class-private-binding.py";code.write_bytes(changed);guard.capture(code)
        original.__dict__.update(helper_native_library=library,helper_native_library_identity=pin(library.read_bytes()))
        exec(compile(changed,str(code),"exec"),original.__dict__)
        construction.update(original_Native=pin(body),derived_Native=pin(changed),whole_Native_inverse_exact=True,
            original_native_function=pin(selected(raw,"native",ast.FunctionDef)),
            original_raw_controls=pin(selected(raw,"raw_controls",ast.FunctionDef)),
            compiler_admission=dict(path=str(current_path),identity=pin(current)))
        write(args.output/"CONSTRUCTION.json",construction);guard.capture(args.output/"CONSTRUCTION.json")
        dispatcher=ObserverDispatcher(library,original) if args.observed else None
        original_result=original.native(args)
        assert original_result["case_count"]==22 and original_result["raw_control_count"]==18
        assert original_result["observed_case_count"]==(10 if args.observed else 0)
        assert original_result["all_inputs_terminal_reread"]
        dispatch_result=dispatcher.close() if dispatcher else None
        write(args.output/"ORIGINAL_NATIVE_RESULT.json",original_result);guard.capture(args.output/"ORIGINAL_NATIVE_RESULT.json")
        compiler._recheck();admitted.recheck();build.recheck();guard.recheck()
        result.update(status="PASS",construction=construction,original=original_result,
            tools=build.selections,commands=build.rows,qualification_inputs=guard.identities(),
            original_helper_inputs=admitted.report(),all_inputs_terminal_reread=True,
            original_test_actions_assertions_and_time_limits_unchanged=True,
            original_C_carrier_executed=False,original_Rust_oracle_rerun=False,
            actual_HIA_images_executed=True,actual_processes_and_native_threads=True,
            observed_effect_gate_qualified=args.observed,observer_dispatch=dispatch_result,
            spawn_interruption_gate_qualified=False,
            installed_public_route_qualified=False,whole_public_execution_graph_qualified=False)
    except BaseException as error:
        result.update(error_type=type(error).__name__,error=str(error),traceback=traceback.format_exc())
        raise
    finally:write(args.output/"RESULT.json",result)
    print(json.dumps(dict(status="PASS",case_count=22,raw_control_count=18,observed_case_count=10 if args.observed else 0,
        output=str(args.output))),flush=True)

if __name__=="__main__":main()
