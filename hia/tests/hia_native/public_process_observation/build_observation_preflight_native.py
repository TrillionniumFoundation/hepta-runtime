#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build the native preflight carrier with one borrowed statx capability."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
import preflight_native_support as support

P,T=support.P,support.T
SOURCES={P+name for name in ("observation_preflight_native_bridge.S","observation_preflight_native_bridge.h",
    "observation_preflight_carrier.c","observation_preflight_carrier.h",
    "author_observation_directory_native.py","observation_directory_native.pseudo",
    "observation_audit_mkdir_native_bridge.S","observation_audit_mkdir_native_bridge.h",
    "statx_metadata_native_bridge.S","statx_metadata_native_bridge.h","statx_availability_native_bridge.S",
    "record_io_native_bridge.S","record_io_native_bridge.h","record_io_native_projection.py","record_io_bridge.S",
    "borrowed_bytes_carrier.h")}
SOURCES.update(T+name for name in ("preflight_native_support.py","build_observation_preflight_native.py"))
SOURCES.update((P+"staged/public_process_observation_directory_native_v1.hepta",
    P+"staged/public_process_observation_directory_native_v1_composition.json"))
MODULES={"directory":P+"staged/public_process_observation_directory_native_v1.hepta",
    "mkdir":P+"staged/public_process_observation_audit_mkdir_v1.hepta",
    "metadata":P+"staged/public_process_statx_metadata_v1.hepta"}
NAMES=("new","start","poll","result","trace","drop","reset","free")

def build(args):
    for name in ("runtime","hepta","cold","baseline"):
        setattr(args,name,getattr(args,name).resolve(strict=True))
    args.output=args.output.absolute();args.output.mkdir()
    guard=support.Guard();guard.capture(Path(__file__));guard.capture(Path(support.__file__))
    assert guard.capture(Path(__file__))==guard.capture(args.runtime/(T+Path(__file__).name))
    assert guard.capture(Path(support.__file__))==guard.capture(args.runtime/(T+"preflight_native_support.py"))
    sources={name:support.pin(guard.capture(args.runtime/name)) for name in sorted(SOURCES|set(MODULES.values()))}
    closure=support.python_closure(args.runtime,[args.runtime/(T+"build_observation_preflight.py"),
        args.runtime/(P+"author_observation_directory_native.py"),args.runtime/"scripts/public_hia_service_compiler.py"],guard)
    tool=support.Build(args.output,guard)
    compiler_path=args.runtime/"scripts/public_hia_service_compiler.py"
    assert support.pin(guard.capture(compiler_path))["sha256"]==support.PINS["scripts/public_hia_service_compiler.py"]
    sys.path.insert(0,str(args.runtime/"scripts"))
    from public_hia_service_compiler import CurrentServiceCompiler
    compiler=CurrentServiceCompiler(args.runtime,args.hepta,args.cold,args.output)
    admission_path=args.output/"COMPILER_ADMISSION.json"
    admission=support.pin(guard.capture(admission_path));assert json.loads(admission_path.read_bytes())==compiler.authority
    original=support.baseline(args,compiler,guard,tool)
    projection=support.load(args.runtime/(P+"record_io_native_projection.py"),"preflight_record_projection",guard)
    record_source,record_projection=projection.derive(guard.capture(args.runtime/(P+"record_io_bridge.S")))
    assert record_source==guard.capture(args.runtime/(P+"record_io_native_bridge.S"))
    # Regeneration uses the real new author and preserves the original source.
    generated=args.output/"author-regeneration"
    tool.run("author-directory-native",[sys.executable,"-I","-B",args.runtime/(P+"author_observation_directory_native.py"),
        "--runtime",args.runtime,"--hepta",args.hepta,"--output",generated],300)
    names={"public_process_observation_directory_native_v1.hepta","public_process_observation_directory_native_v1_composition.json"}
    assert {p.name for p in generated.iterdir()}==names
    for name in names:
        assert guard.capture(generated/name)==guard.capture(args.runtime/(P+"staged/"+name))
    components={}
    for name,source in MODULES.items():
        path=compiler.compile("preflight-native-"+name,args.runtime/source)
        meta=json.loads(guard.capture(path));image=support.member(path.parent,meta["image"])
        row=dict(source_path=source,source=support.pin(guard.capture(args.runtime/source)),
            manifest=str(path.relative_to(args.output)),manifest_identity=support.pin(path.read_bytes()),
            image_identity=support.pin(guard.capture(image)))
        assert meta["source_sha256"]==row["source"]["sha256"] and meta["image_sha256"]==row["image_identity"]["sha256"]
        assert meta["compiler_commit"]==compiler.authority["source_identity"]["commit"]
        assert meta["compiler_sha256"]==compiler.authority["compiler"]["sha256"]
        guard.capture(support.member(path.parent,meta["source"]),row["source"])
        guard.capture(path.parent/"build.json");components[name]=row
    objects=[]
    for name in ("observation_preflight_native_bridge","observation_audit_mkdir_native_bridge",
                 "statx_metadata_native_bridge","statx_availability_native_bridge","record_io_native_bridge"):
        target=args.output/(name+".o")
        tool.run("assemble-"+name,[tool.tools["as"],"--64","-o",target,args.runtime/(P+name+".S")])
        guard.capture(target);objects.append(target)
    elf=args.output/"preflight-native.elf"
    tool.run("link-native",[tool.tools["ld"],"-nostdlib","-static","--no-dynamic-linker","-z","noexecstack",
        "-e","runtime_observation_preflight_new_native","-Ttext=0x100000","-o",elf,*objects])
    production=support.structure(elf,tool,guard)
    export=args.output/"test-private-exports.S";text=".intel_syntax noprefix\n.section .text\n"
    for name in NAMES:
        text+=".global runtime_observation_preflight_"+name+"\n.type runtime_observation_preflight_"+name+",@function\nruntime_observation_preflight_"+name+":\n jmp runtime_observation_preflight_"+name+"_native\n"
    text+=".global test_preflight_anchor_init\n.type test_preflight_anchor_init,@function\ntest_preflight_anchor_init:\n jmp hia_runtime_statx_native_init\n"
    text+='.section .note.GNU-stack,"",@progbits\n';export.write_text(text);guard.capture(export)
    obj=args.output/"test-private-exports.o"
    tool.run("assemble-test-exports",[tool.tools["as"],"--64","-o",obj,export]);guard.capture(obj)
    library=args.output/"preflight-native-test.so"
    tool.run("link-test-library",[tool.tools["ld"],"-shared","-Bsymbolic","-z","defs","-z","noexecstack","-o",library,*objects,obj])
    library_identity=support.pin(guard.capture(library))
    dynamic=tool.run("test-library-dynamic",[tool.tools["readelf"],"-dW",library]);assert b"NEEDED" not in dynamic
    compiler._recheck();tool.recheck();guard.recheck()
    report=dict(schema="hepta.runtime.observation-preflight-native-build.v1",status="PASS",sources=sources,
        components=components,compiler_admission=admission,baseline=original,
        author_regeneration_byte_exact=True,author_regeneration_exact_file_set=sorted(names),
        complete_original_record_bridge_inverse=record_projection,
        production_elf=dict(path=elf.name,**production),library=dict(path=library.name,identity=library_identity),
        python_import_sources=closure,actual_loaded_runtime_modules=support.check_loaded_modules(args.runtime,guard),
        tools=tool.selections,commands=tool.rows,qualification_inputs=guard.identities(),
        all_inputs_terminal_reread=True,public_route_qualified=False,installed_process_anchor_qualified=False)
    guard.recheck();support.write(args.output/"CONSTRUCTION.json",report)
    print(json.dumps(dict(status="PASS",components=list(components),production=production,output=str(args.output))),flush=True)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","baseline","output"):p.add_argument("--"+name,type=Path,required=True)
    build(p.parse_args())

if __name__=="__main__":main()
