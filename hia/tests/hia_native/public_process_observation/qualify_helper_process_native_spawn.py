#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run the unchanged fourteen Rust spawn comparisons on the native carrier."""
import argparse
import ast
import ctypes
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import sys
import traceback
from types import ModuleType

TESTS="tests/hia_native/public_process_observation/"
PREFIX="authoring/public_process_v1/"
ORIGINAL="54da58af915dae0e3dd3b3020d991df2df67765111f32fd097c48761ccb49b14"
SPAWN="7bb4af7cd21081c0c4ec94c15127b13f1ff77e7b7c5fa214e2b4bfbba0c7a272"
NATIVE="484f09d913100427edcb28ad8bd80f9d6353ee3d807c09ec71506c85845471f7"
COMPILER="9855d8deb83301fd6486addfd21469c30e7af268048ad5610a69c9c6c8910576"
SCHEMA="hepta.runtime.helper-native-spawn-construction.v1"
SOURCES={TESTS+name for name in ("qualify_helper_process.py","qualify_helper_process_spawn.py",
    "qualify_helper_process_native.py","qualify_helper_process_native_spawn.py",
    "helper_process_native_spawn_observer.c","helper_process_native_spawn_projection.py")}
SOURCES.update(PREFIX+name for name in ("helper_process_native_bridge.S","helper_process_native_bridge.h"))

def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def write(path,value):path.write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")

def module(path,name,expected=None):
    raw=path.read_bytes()
    if expected is not None:assert pin(raw)["sha256"]==expected,(str(path),pin(raw),expected)
    value=ModuleType(name);value.__file__=str(path)
    exec(compile(raw,str(path),"exec"),value.__dict__)
    return value,raw

def roots(args):
    args.runtime=args.runtime.resolve(strict=True);args.build=args.build.resolve(strict=True)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));os.umask(0o077)
    for name in ("LD_PRELOAD","LD_AUDIT","LD_LIBRARY_PATH"):
        assert not os.environ.get(name),name
    original,raw=module(args.runtime/(TESTS+"qualify_helper_process.py"),"qualify_helper_process",ORIGINAL)
    sys.modules["qualify_helper_process"]=original
    native,native_raw=module(args.runtime/(TESTS+"qualify_helper_process_native.py"),"native_helper_gate",NATIVE)
    spawn,spawn_raw=module(args.runtime/(TESTS+"qualify_helper_process_spawn.py"),"original_spawn_gate",SPAWN)
    return original,raw,native,native_raw,spawn,spawn_raw

def binding(original,native,raw,library):
    body=native.selected(raw,"Native",ast.ClassDef)
    before=b'        self.library_identity=item["identity"];self.lib=ctypes.CDLL(str(path))\n'
    after=b'        self.library_identity=helper_native_library_identity;self.lib=ctypes.CDLL(str(helper_native_library))\n'
    assert body.count(before)==1 and after not in body
    changed=body.replace(before,after);assert changed.replace(after,before)==body
    original.__dict__.update(helper_native_library=library,helper_native_library_identity=pin(library.read_bytes()))
    exec(compile(changed,str(library.parent/"original-native-class-private-binding.py"),"exec"),original.__dict__)
    return changed,dict(original=pin(body),derived=pin(changed),whole_class_inverse_exact=True)

def worker(args):
    original,raw,native,_native_raw,spawn,spawn_raw=roots(args)
    guard=original.InputGuard()
    construction_raw=guard.capture(args.spawn_construction)
    assert pin(construction_raw)["sha256"]==args.spawn_construction_sha256
    construction=json.loads(construction_raw)
    assert construction["schema"]==SCHEMA and construction["status"]=="PASS"
    assert construction["runtime"]==str(args.runtime) and construction["original_build"]==str(args.build)
    assert set(construction["sources"])==SOURCES
    for name,identity in construction["sources"].items():guard.capture(args.runtime/name,identity)
    for name,identity in construction["qualification_inputs"].items():guard.capture(Path(name),identity)
    assert guard.capture(Path(__file__))==guard.capture(args.runtime/(TESTS+Path(__file__).name))
    library=Path(construction["library"]["path"])
    guard.capture(library,construction["library"]["identity"])
    admitted=original.NativeInputs(args)
    changed,proof=binding(original,native,raw,library)
    assert proof==construction["native_class_binding"]
    assert guard.capture(library.parent/"original-native-class-private-binding.py")==changed
    assert native.selected(spawn_raw,"worker",ast.FunctionDef)==guard.capture(library.parent/"original-spawn-worker.py")
    guard.recheck();admitted.recheck()
    lib=ctypes.CDLL(str(library))
    lib.test_helper_spawn_initialize.argtypes=[ctypes.c_char_p,ctypes.c_char_p]
    lib.test_helper_spawn_initialize.restype=ctypes.c_uint32
    case=os.environ["HIA_HELPER_SPAWN_CASE"].encode();trace=os.fsencode(os.environ["HIA_HELPER_SPAWN_TRACE"])
    assert lib.test_helper_spawn_initialize(case,trace)==0
    spawn.worker(args)
    admitted.recheck();guard.recheck()

def parent(args):
    original,raw,native,native_raw,spawn,spawn_raw=roots(args)
    args.hepta=args.hepta.resolve(strict=True);args.cold=args.cold.resolve(strict=True)
    args.original_qualification=args.original_qualification.resolve(strict=True)
    args.output=args.output.absolute();args.output.mkdir()
    args.observed=False;args.carrier="production"
    result=dict(schema="hepta.runtime.helper-native-spawn-qualification.v1",status="FAIL")
    try:
        guard=original.InputGuard()
        sources={name:pin(guard.capture(args.runtime/name)) for name in sorted(SOURCES)}
        assert guard.capture(Path(__file__))==guard.capture(args.runtime/(TESTS+Path(__file__).name))
        assert sources[TESTS+"qualify_helper_process.py"]["sha256"]==ORIGINAL
        assert sources[TESTS+"qualify_helper_process_spawn.py"]["sha256"]==SPAWN
        assert sources[TESTS+"qualify_helper_process_native.py"]["sha256"]==NATIVE
        admitted=original.NativeInputs(args)
        compiler_source=guard.capture(args.runtime/"scripts/public_hia_service_compiler.py")
        assert pin(compiler_source)["sha256"]==COMPILER
        sys.path.insert(0,str(args.runtime/"scripts"))
        from public_hia_service_compiler import CurrentServiceCompiler
        directory=args.output/"full-compiler-readback";directory.mkdir()
        compiler=CurrentServiceCompiler(args.runtime,args.hepta,args.cold,directory)
        current_path=directory/"COMPILER_ADMISSION.json";current_raw=guard.capture(current_path)
        assert json.loads(current_raw)==compiler.authority
        previous=json.loads(admitted.guard.capture(args.build/"COMPILER_ADMISSION.json"))
        for field in ("source_identity","compiler","profile"):assert previous[field]==compiler.authority[field]
        build=native.Build(args,guard)
        # Fix the actual compiler selected by both the new freestanding hook
        # and the unchanged original LD_PRELOAD observer command before use.
        chosen=shutil.which("cc");assert chosen is not None
        cc=Path(chosen).resolve(strict=True)
        build.tools["cc"]=cc;build.selections["cc"]=dict(selected=chosen,resolved=str(cc),identity=pin(guard.capture(cc)))
        guard.capture(Path(sys.executable).resolve(strict=True))
        _plain_library,production=native.construct(args,guard,build)
        projection,_=module(args.runtime/(TESTS+"helper_process_native_spawn_projection.py"),"native_spawn_projection")
        derived,derivation=projection.derive(guard.capture(args.runtime/(PREFIX+"helper_process_native_bridge.S")))
        assembly=args.output/"helper-native-spawn-observed.S";assembly.write_bytes(derived);guard.capture(assembly)
        obj=args.output/"helper-native-spawn-observed.o"
        build.run("assemble-spawn-observed",[build.tools["as"],"--64","-o",obj,assembly]);guard.capture(obj)
        hook=args.output/"helper-native-spawn-observer.o"
        build.run("compile-spawn-observer",[cc,"-std=c11","-O2","-g0","-fPIC","-ffreestanding","-fno-builtin",
            "-fno-stack-protector","-fno-unwind-tables","-fno-asynchronous-unwind-tables",
            "-Wall","-Wextra","-Werror","-c",args.runtime/(TESTS+"helper_process_native_spawn_observer.c"),"-o",hook])
        guard.capture(hook)
        undefined=build.run("spawn-observer-undefined",[build.tools["nm"],"-u",hook]);assert not undefined.strip()
        library=args.output/"helper-native-spawn-test.so"
        build.run("link-spawn-library",[build.tools["ld"],"-shared","-Bsymbolic","-z","defs","-z","noexecstack","-o",library,
            obj,hook,args.output/"test-private-exports.o"])
        library_raw=guard.capture(library)
        dynamic=build.run("spawn-library-dynamic",[build.tools["readelf"],"-dW",library]);assert b"NEEDED" not in dynamic
        changed,binding_proof=binding(original,native,raw,library)
        path=args.output/"original-native-class-private-binding.py";path.write_bytes(changed);guard.capture(path)
        worker_source=native.selected(spawn_raw,"worker",ast.FunctionDef)
        path=args.output/"original-spawn-worker.py";path.write_bytes(worker_source);guard.capture(path)
        main_source=native.selected(spawn_raw,"main",ast.FunctionDef)
        before=b'                else:argv=[sys.executable,"-I","-B",str(Path(__file__)),"--worker","--runtime",str(args.runtime),"--build",str(args.build)]+(["--blocked"] if blocked else [])\n'
        after=b'                else:\n                    argv=[sys.executable,"-I","-B",str(native_spawn_worker),"--worker","--runtime",str(args.runtime),"--build",str(args.build),"--spawn-construction",str(native_spawn_construction),"--spawn-construction-sha256",native_spawn_construction_sha256]+(["--blocked"] if blocked else [])\n                    env.pop("LD_PRELOAD",None)\n'
        assert main_source.count(before)==1 and after not in main_source
        changed_main=main_source.replace(before,after);assert changed_main.replace(after,before)==main_source
        path=args.output/"original-spawn-main-private-binding.py";path.write_bytes(changed_main);guard.capture(path)
        construction=dict(schema=SCHEMA,status="PASS",runtime=str(args.runtime),original_build=str(args.build),
            sources=sources,qualification_inputs=guard.identities(),library=dict(path=str(library),identity=pin(library_raw)),
            production=production,derivation=derivation,native_class_binding=binding_proof,
            original_worker=pin(worker_source),original_main=pin(main_source),derived_main=pin(changed_main),
            whole_main_inverse_exact=True,all_original_cases_expectations_and_budgets_unchanged=True,
            original_Rust_LD_PRELOAD_observer_unchanged=True,native_syscall_observer_is_test_only=True,
            compiler_admission=dict(path=str(current_path),identity=pin(current_raw)))
        construction_path=args.output/"SPAWN_CONSTRUCTION.json";write(construction_path,construction)
        construction_raw=guard.capture(construction_path)
        spawn.__dict__.update(native_spawn_worker=Path(__file__).resolve(),native_spawn_construction=construction_path,
            native_spawn_construction_sha256=pin(construction_raw)["sha256"])
        exec(compile(changed_main,str(args.output/"original-spawn-main-private-binding.py"),"exec"),spawn.__dict__)
        # The parent's imports still use the complete original qualifier. The
        # private Native binding is executed only by the isolated native worker.
        original_native=native.selected(raw,"Native",ast.ClassDef)
        exec(compile(original_native,str(args.runtime/(TESTS+"qualify_helper_process.py")),"exec"),original.__dict__)
        saved=sys.argv
        sys.argv=[str(args.runtime/(TESTS+"qualify_helper_process_spawn.py")),"--runtime",str(args.runtime),"--build",str(args.build),
            "--original-qualification",str(args.original_qualification),"--output",str(args.output/"original-fourteen")]
        try:spawn.main()
        finally:sys.argv=saved
        original_result_path=args.output/"original-fourteen/RESULT.json"
        original_result_raw=guard.capture(original_result_path);report=json.loads(original_result_raw)
        assert report["status"]=="PASS" and report["case_count"]==14 and report["all_inputs_terminal_reread"] is True
        for path,expected in report["qualification_inputs"].items():guard.capture(Path(path),expected)
        for path in report["absent_qualification_inputs"]:guard.absent(Path(path))
        compiler._recheck();admitted.recheck();build.recheck();guard.recheck()
        result.update(status="PASS",case_count=14,construction=construction,
            original_comparison=dict(path=str(original_result_path),identity=pin(original_result_raw),report=report),
            commands=build.rows,tools=build.selections,qualification_inputs=guard.identities(),
            absent_qualification_inputs=sorted(map(str,guard.missing)),
            original_helper_inputs=admitted.report(),all_inputs_terminal_reread=True,
            actual_HIA_images_executed=True,actual_native_threads_fork_exec_handshake_and_reap=True,
            original_Rust_oracle_rerun=True,original_C_carrier_executed=False,
            original_fourteen_cases_and_eight_second_limits_unchanged=True,
            installed_public_route_qualified=False,whole_public_execution_graph_qualified=False)
    except BaseException as error:
        result.update(error_type=type(error).__name__,error=str(error),traceback=traceback.format_exc());raise
    finally:write(args.output/"RESULT.json",result)
    print(json.dumps(dict(status="PASS",case_count=14,output=str(args.output))),flush=True)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","build"):parser.add_argument("--"+name,type=Path,required=True)
    for name in ("hepta","cold","original-qualification","output","spawn-construction"):
        parser.add_argument("--"+name,type=Path)
    parser.add_argument("--spawn-construction-sha256")
    parser.add_argument("--worker",action="store_true");parser.add_argument("--blocked",action="store_true")
    args=parser.parse_args()
    if args.worker:
        assert args.spawn_construction and args.spawn_construction_sha256
        worker(args)
    else:
        assert args.hepta and args.cold and args.original_qualification and args.output
        parent(args)

if __name__=="__main__":main()
