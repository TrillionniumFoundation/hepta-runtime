#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Construct the actual native startup, canonical and shared metadata graph."""
import argparse
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import preflight_native_support as support

P,T=support.P,support.T
ORIGINAL_BUILDER="d4f9d4d069748867a8676ef1e5417455539ba1a94979250906af3581b851d268"
MODULES={
    "controller_startup":P+"staged/public_process_controller_startup_v1.hepta",
    "controller_manifest":P+"staged/public_process_controller_manifest_v1.hepta",
    "controller_manifest_error":P+"staged/public_process_controller_manifest_error_v1.hepta",
    "controller_role":P+"staged/public_process_controller_role_file_v1.hepta",
    "canonical":"native/local_canonical.hepta",
    "metadata":P+"staged/public_process_statx_metadata_v1.hepta",
}
NATIVE=("controller_startup_native_bridge.S","controller_startup_native_bridge.h",
    "controller_startup_effect_native_bridge.S","controller_startup_effect_native_projection.py",
    "controller_startup_canonical_native_bridge.S",
    "controller_role_file_native_bridge.S","controller_role_file_native_bridge.h",
    "controller_role_file_native_projection.py",
    "statx_metadata_native_bridge.S","statx_metadata_native_bridge.h","statx_availability_native_bridge.S",
    "borrowed_bytes_carrier.h")
ORIGINAL={P+"controller_startup_carrier.c":"a0faf7e3bd093f3df6301e57215cc6b5cbe19252d115b1a62d46491956c1a135",
    P+"controller_startup_bridge.S":"fecf5bae7c1fdad9e41b36eee8d649ac47db9b560bcabc5ec19d2440febdd668",
    P+"controller_role_file_bridge.S":"31c9eba206377d7b3a1a79450fb7997312606a28fe6f13a62bcf96c5fcfc2b6e",
    "asm/jobs_audit_pump.S":"521e18f1f521208699b4e746d868f30b812e6adfa670e305cdcb25e5540e3ffd",
    "asm/jobs_audit_canonical.S":"deca6d609186edba299e868ccf94fb13fce208151cb743fa89cd6a3556a631e1",
    T+"build_controller_startup.py":ORIGINAL_BUILDER}
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","output"):parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args()
    for name in ("runtime","hepta","cold"):setattr(args,name,getattr(args,name).resolve(strict=True))
    args.output=args.output.absolute();args.output.mkdir()
    guard=support.Guard();guard.capture(Path(__file__));guard.capture(Path(support.__file__))
    assert guard.capture(Path(__file__))==guard.capture(args.runtime/(T+Path(__file__).name))
    assert guard.capture(Path(support.__file__))==guard.capture(args.runtime/(T+"preflight_native_support.py"))
    names={P+n for n in NATIVE}|set(ORIGINAL)|set(MODULES.values())|{
        T+"build_controller_startup_native.py",T+"preflight_native_support.py",
        "native/local_canonical_composition.json","native/local_canonical_layout.json",
        "scripts/jobs_audit_author_canonical.py","scripts/local_canonical_adapter.S","asm/jobs_audit_canonical.json"}
    sources={name:support.pin(guard.capture(args.runtime/name)) for name in sorted(names)}
    for name,expected in ORIGINAL.items():assert sources[name]["sha256"]==expected,name
    closure=support.python_closure(args.runtime,[args.runtime/"scripts/public_hia_service_compiler.py",
        args.runtime/(T+"build_controller_startup.py"),
        args.runtime/(P+"controller_role_file_native_projection.py"),
        args.runtime/(P+"controller_startup_effect_native_projection.py")],guard)
    build=support.Build(args.output,guard)
    sys.path.insert(0,str(args.runtime/"scripts"))
    from public_hia_service_compiler import CurrentServiceCompiler
    compiler=CurrentServiceCompiler(args.runtime,args.hepta,args.cold,args.output)
    admission=support.pin(guard.capture(args.output/"COMPILER_ADMISSION.json"))
    # Whole-source inverses, rather than a replacement suffix or renamed old C.
    projections={}
    for stem,old,expected_names in (
        ("controller_role_file","controller_role_file_bridge.S",{"controller_role_file_native_bridge.S","controller_role_file_native_bridge.h","PROJECTION.json"}),
        ("controller_startup_effect","controller_startup_bridge.S",{"controller_startup_effect_native_bridge.S","PROJECTION.json"})):
        module=support.load(args.runtime/(P+stem+"_native_projection.py"),"native_startup_"+stem,guard)
        derived,proof=module.derive(guard.capture(args.runtime/(P+old)))
        assert derived==guard.capture(args.runtime/(P+stem+"_native_bridge.S"))
        directory=args.output/(stem+"-regenerated")
        build.run("author-"+stem,[sys.executable,"-I","-B",args.runtime/(P+stem+"_native_projection.py"),
            "--original",args.runtime/(P+old),"--output",directory])
        assert {p.name for p in directory.iterdir()}==expected_names
        for path in directory.iterdir():
            raw=guard.capture(path)
            if path.name!="PROJECTION.json":assert raw==guard.capture(args.runtime/(P+path.name))
        assert json.loads((directory/"PROJECTION.json").read_bytes())==proof
        projections[stem]=proof
    canonical=args.output/"canonical-regenerated"
    build.run("author-original-canonical",[sys.executable,"-I","-B",args.runtime/"scripts/jobs_audit_author_canonical.py",
        "--source",args.runtime,"--output",canonical])
    assert {p.name for p in canonical.iterdir()}=={"jobs_audit_canonical.S","jobs_audit_canonical.json"}
    for name in ("jobs_audit_canonical.S","jobs_audit_canonical.json"):
        assert guard.capture(canonical/name)==guard.capture(args.runtime/"asm"/name)
    modules=dict(MODULES)
    modules["sha256"]=str(args.hepta/"examples/hia_bootstrap/sha256.hepta")
    components={}
    for name,source in modules.items():
        source_path=Path(source)
        if not source_path.is_absolute():source_path=args.runtime/source_path
        before=guard.capture(source_path)
        manifest=compiler.compile("startup-native-"+name.replace("_","-"),source_path)
        meta=json.loads(guard.capture(manifest));image=support.member(manifest.parent,meta["image"])
        row=dict(source_path=source,source=support.pin(before),
            manifest=str(manifest.relative_to(args.output)),manifest_identity=support.pin(manifest.read_bytes()),
            image_identity=support.pin(guard.capture(image)))
        assert meta["source_sha256"]==row["source"]["sha256"] and meta["image_sha256"]==row["image_identity"]["sha256"]
        assert meta["compiler_commit"]==compiler.authority["source_identity"]["commit"]
        assert meta["compiler_sha256"]==compiler.authority["compiler"]["sha256"]
        guard.capture(support.member(manifest.parent,meta["source"]),row["source"])
        guard.capture(manifest.parent/"build.json");components[name]=row
    combined=args.output/"startup-common-canonical.S"
    parts=[guard.capture(args.runtime/name) for name in ("asm/jobs_audit_pump.S","asm/jobs_audit_canonical.S",
        P+"controller_startup_canonical_native_bridge.S")]
    combined.write_bytes(b"\n".join(parts));guard.capture(combined)
    # The original pump is included only for its existing map/grow and complete
    # canonical dispatcher. No jobs_audit_invoke runs in startup qualification.
    common=dict(assembly=support.pin(combined.read_bytes()),parts=[support.pin(p) for p in parts],
        complete_original_parts_unchanged=True,separator_hex="0a",
        sole_canonical_dispatcher=True,ordinary_audit_append_execution_qualified=False)
    paths=[combined]+[args.runtime/(P+n) for n in ("controller_startup_native_bridge.S",
        "controller_startup_effect_native_bridge.S","controller_role_file_native_bridge.S",
        "statx_metadata_native_bridge.S","statx_availability_native_bridge.S")]
    objects=[]
    for index,path in enumerate(paths):
        obj=args.output/(str(index)+"-"+path.stem+".o")
        build.run("assemble-"+str(index),[build.tools["as"],"--64","-o",obj,path]);guard.capture(obj);objects.append(obj)
    elf=args.output/"startup-native.elf"
    build.run("production-link",[build.tools["ld"],"-nostdlib","-static","--no-dynamic-linker","-z","noexecstack",
        "-e","runtime_controller_startup_text","-Ttext=0x100000","-o",elf,*objects])
    structure=support.structure(elf,build,guard)
    export=args.output/"test-private-exports.S"
    text=".intel_syntax noprefix\n.section .text\n"
    for name,target in (("runtime_controller_startup_native","runtime_controller_startup_text"),
        ("runtime_controller_startup_unmap","runtime_controller_startup_unmap_text"),
        ("test_startup_anchor_init","hia_runtime_statx_native_init"),
        ("test_startup_anchor_set","hia_runtime_statx_native_store"),
        ("test_startup_canonical","runtime_controller_startup_canonical_text"),
        ("test_startup_effect","runtime_controller_startup_effect_text"),
        ("test_startup_role_effect","runtime_controller_role_file_effect_text")):
        text+=".global "+name+"\n.type "+name+",@function\n"+name+":\n jmp "+target+"\n"
    text+='.section .note.GNU-stack,"",@progbits\n';export.write_text(text);guard.capture(export)
    obj=args.output/"test-private-exports.o"
    build.run("assemble-test-exports",[build.tools["as"],"--64","-o",obj,export]);guard.capture(obj)
    library=args.output/"startup-native-test.so"
    build.run("test-link",[build.tools["ld"],"-shared","-Bsymbolic","-z","defs","-z","noexecstack","-o",library,*objects,obj])
    library_identity=support.pin(guard.capture(library))
    dynamic=build.run("test-dynamic",[build.tools["readelf"],"-dW",library]);assert b"NEEDED" not in dynamic
    compiler._recheck();build.recheck();guard.recheck()
    report=dict(schema="hepta.runtime.controller-startup-native-build.v1",status="PASS",
        sources=sources,components=components,compiler_admission=admission,projections=projections,
        canonical_common=common,original_canonical_author_regeneration_byte_exact=True,
        production_elf=dict(path=elf.name,**structure),library=dict(path=library.name,identity=library_identity),
        commands=build.rows,tools=build.selections,python_import_sources=closure,
        actual_loaded_runtime_modules=support.check_loaded_modules(args.runtime,guard),
        qualification_inputs=guard.identities(),all_inputs_terminal_reread=True,
        public_route_qualified=False,actual_installed_startup_qualified=False,
        actual_process_environment_qualified=False)
    guard.recheck();support.write(args.output/"CONSTRUCTION.json",report)
    print(json.dumps(dict(status="PASS",components=len(components),production=structure,output=str(args.output))),flush=True)
if __name__=="__main__":main()
