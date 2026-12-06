#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Normal cold HIA build and reproducible freestanding C-to-text construction."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import sys
import time
import traceback
from types import ModuleType

SUPPORT_SHA="834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60"
P="authoring/public_process_v1/"
T="tests/hia_native/public_process_observation/"
C_FLAGS=("-O2","-ffreestanding","-fno-builtin","-fno-stack-protector",
    "-fno-asynchronous-unwind-tables","-fno-unwind-tables","-fno-ident","-fno-jump-tables",
    "-fno-tree-switch-conversion","-fno-tree-loop-distribute-patterns","-fno-tree-vectorize",
    "-fno-tree-slp-vectorize","-fno-strict-aliasing","-fcf-protection=none","-Wall","-Wextra","-Werror")

def carrier(args,guard,commands,support):
    source=args.source/"observation_legacy_status_helpers_native.c"
    header=args.source/"observation_legacy_status_helpers_native_bridge.h"
    guard.capture(source);guard.capture(header)
    tools={name:Path(shutil.which(name)).resolve(strict=True) for name in ("cc","as","ld","readelf","nm","objcopy")}
    for name,path in tools.items():commands.run("version-"+name,[path,"--version"],timeout=30)
    for name in ("GCC_EXEC_PREFIX","COMPILER_PATH","CPATH","C_INCLUDE_PATH","CPLUS_INCLUDE_PATH","LIBRARY_PATH"):
        assert not os.environ.get(name),name
    environment=dict(os.environ,LC_ALL="C",LANG="C")
    selected={}
    for name in ("cc1","collect2","as","ld"):
        value=commands.run("selected-"+name,[tools["cc"],"-print-prog-name="+name],timeout=30,env=environment).decode().strip()
        path=(Path(value) if "/" in value else Path(shutil.which(value))).resolve(strict=True)
        selected[name]=dict(path=str(path),**support.pin(guard.capture(path)))
    target=commands.run("cc-target",[tools["cc"],"-dumpmachine"],timeout=30,env=environment).decode().strip()
    assert target=="x86_64-linux-gnu",target
    dependencies=commands.run("production-header-closure",[tools["cc"],*C_FLAGS,"-M","-MT","input",source],timeout=30,env=environment)
    content=dependencies.decode().replace("\\\n"," ");assert content.startswith("input:")
    for path in shlex.split(content.split(":",1)[1]):guard.capture(Path(path).resolve(strict=True))
    produced={}
    for label,extra in (("production",()),("observed",("-DHIA_LEGACY_HELPERS_OBSERVED=1",))):
        assembly=args.output/("legacy-helpers-"+label+".S")
        commands.run("generate-"+label,[tools["cc"],*C_FLAGS,*extra,"-S",source,"-o",assembly],timeout=30,env=environment)
        raw=guard.capture(assembly)
        replay=args.output/("legacy-helpers-"+label+"-replayed.S")
        commands.run("reproduce-"+label,[tools["cc"],*C_FLAGS,*extra,"-S",source,"-o",replay],timeout=30,env=environment)
        assert guard.capture(replay)==raw
        obj=args.output/("legacy-helpers-"+label+".o")
        commands.run("assemble-"+label,[tools["as"],"--64","-o",obj,assembly],timeout=30)
        allocated=support.elf_domain(guard.capture(obj))
        undefined=commands.run("undefined-"+label,[tools["nm"],"-u",obj],timeout=30).decode()
        assert {line.split()[-1] for line in undefined.splitlines()}=={
            "hia_runtime_statx_native_validate","runtime_statx_metadata_native",
            "runtime_observation_status_helpers_selected","runtime_observation_status_helpers_acquire"}
        produced[label]=dict(assembly=str(assembly),assembly_identity=support.pin(raw),
            object=str(obj),object_identity=support.pin(guard.capture(obj)),allocated=allocated,
            complete_actual_c_compilation_replayed_byte_exact=True)
    dependencies=[args.status5_source/"observation_status_helpers_native_bridge.S",
        args.runtime/(P+"statx_metadata_native_bridge.S"),args.runtime/(P+"statx_availability_native_bridge.S")]
    objects=[]
    for index,path in enumerate(dependencies):
        guard.capture(path);obj=args.output/("original-dependency-"+str(index)+".o")
        commands.run("assemble-original-"+str(index),[tools["as"],"--64","-o",obj,path],timeout=30)
        guard.capture(obj);objects.append(obj)
    elf=args.output/"legacy-helpers-production.elf"
    commands.run("link-production",[tools["ld"],"-nostdlib","-static","--no-dynamic-linker","-z","noexecstack",
        "-e","runtime_observation_legacy_helpers_selected_native","-Ttext=0x100000","-o",elf,
        Path(produced["production"]["object"]),*objects],timeout=30)
    allocated=support.elf_domain(guard.capture(elf))
    headers=commands.run("production-headers",[tools["readelf"],"-lW",elf],timeout=30)
    relocs=commands.run("production-relocations",[tools["readelf"],"-rW",elf],timeout=30)
    dynamic=commands.run("production-dynamic",[tools["readelf"],"-dW",elf],timeout=30)
    undefined=commands.run("production-undefined",[tools["nm"],"-u",elf],timeout=30)
    assert b"INTERP" not in headers and b"RWE" not in headers and b"GNU_STACK" in headers
    assert b"There are no relocations" in relocs and b"There is no dynamic section" in dynamic and not undefined
    text=args.output/"legacy-helpers-production.text"
    commands.run("production-text",[tools["objcopy"],"--only-section=.text","-O","binary",elf,text],timeout=30)
    guard.capture(text)
    # Original installed startup transports remain test-only. They construct the
    # same actual published cell for both the old status5 and the new capability.
    test_inputs=[args.runtime/(P+name) for name in
        ("controller_startup_carrier.c","controller_startup_bridge.S","controller_role_file_bridge.S")]
    test_inputs += [args.status5_source/"status_helpers_native_test_support.c",
                   args.source/"legacy_status_helpers_native_test.S",*dependencies]
    includes=["-I",args.source,"-I",args.status5_source,"-I",args.runtime/P]
    for path in test_inputs:guard.capture(path)
    for index,path in enumerate(p for p in test_inputs if p.suffix==".c"):
        deps=commands.run("test-headers-"+str(index),[tools["cc"],"-M","-MT","input",*includes,path],timeout=30,env=environment)
        for p in shlex.split(deps.decode().replace("\\\n"," ").split(":",1)[1]):guard.capture(Path(p).resolve(strict=True))
    libraries={}
    for label,row in produced.items():
        library=args.output/("legacy-helpers-"+label+"-test.so")
        commands.run("test-library-"+label,[tools["cc"],"-shared","-fPIC","-Wl,-z,noexecstack","-Wl,-Bsymbolic",
            "-Wall","-Wextra","-Werror",*includes,"-o",library,*test_inputs,Path(row["assembly"])],timeout=30,env=environment)
        libraries[label]=dict(path=str(library),**support.pin(guard.capture(library)))
    fixture=args.output/"unexecuted-helper.S"
    fixture.write_text(".text\n.global _start\n_start:\n mov $41,%edi\n mov $60,%eax\n syscall\n.section .note.GNU-stack,\"\",@progbits\n")
    guard.capture(fixture);binary=args.output/"unexecuted-helper.elf"
    commands.run("helper-fixture",[tools["cc"],"-nostdlib","-static","-no-pie","-Wl,-e,_start",fixture,"-o",binary],timeout=30)
    return dict(source=support.pin(guard.capture(source)),header=support.pin(guard.capture(header)),
        compiler_selected_programs=selected,compiler_target=target,flags=list(C_FLAGS),variants=produced,
        production_elf=dict(path=str(elf),**support.pin(guard.capture(elf))),production_allocated=allocated,
        production_text=dict(path=str(text),**support.pin(guard.capture(text))),libraries=libraries,
        fixture=dict(path=str(binary),**support.pin(guard.capture(binary))),
        production_no_libc_tls_writable_static_or_unresolved_relocation=True,
        test_libraries_are_not_production=True)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","rust-std","source","authored","status5-source","support","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    a=parser.parse_args()
    for name in ("runtime","hepta","cold","rust_std","source","authored","status5_source","support"):
        setattr(a,name,getattr(a,name).resolve(strict=True))
    a.output=a.output.absolute();a.output.mkdir(mode=0o700);os.umask(0o022)
    start=time.monotonic();images={}
    report=dict(schema="hepta.runtime.legacy-status-helpers-build.v1",status="FAIL",
        helper_behavior_qualified=False,public_route_qualified=False)
    raw=a.support.read_bytes();assert hashlib.sha256(raw).hexdigest()==SUPPORT_SHA
    support=ModuleType("legacy_status_exact_support");support.__file__=str(a.support)
    exec(compile(raw,str(a.support),"exec",dont_inherit=True),support.__dict__)
    guard=support.Guard();commands=support.Commands(a.output,guard)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        guard.capture(a.support);guard.capture(Path(__file__));guard.capture(Path(sys.executable).resolve(strict=True))
        def regen(label,path,extra=()):
            module=support.module("legacy_helpers_author_"+label,path,guard.capture(path))
            references=getattr(module,"REFERENCES",getattr(module,"PINS",{}))
            for name,digest in references.items():assert support.pin(guard.capture(a.runtime/name))["sha256"]==digest,name
            for name,digest in getattr(module,"STANDARD",{}).items():
                assert support.pin(guard.capture(a.rust_std/name))["sha256"]==digest,name
            generated=a.output/("regenerated-"+label)
            commands.run("normal-author-"+label,[sys.executable,"-I","-B",path,"--runtime",a.runtime,
                "--hepta",a.hepta,*extra,"--output",generated],timeout=180)
            guard.tree(generated);return module,generated
        guard.capture(a.source/"observation_legacy_status_helpers.pseudo")
        author,own=regen("legacy",a.source/"author_observation_legacy_status_helpers.py",("--rust-std",a.rust_std))
        expected={p.name:guard.capture(p) for p in a.authored.iterdir()}
        assert {p.name for p in own.iterdir()}==set(expected)=={author.PREFIX+s for s in (".hepta",".pseudo","_composition.json")}
        for name,raw in expected.items():assert guard.capture(own/name)==raw
        guard.capture(a.status5_source/"observation_status_helpers.pseudo")
        old_author,old=regen("status5",a.status5_source/"author_observation_status_helpers.py",("--rust-std",a.rust_std))
        for suffix in (".hepta",".pseudo","_composition.json"):
            assert guard.capture(old/(old_author.PREFIX+suffix))==guard.capture(a.runtime/(P+"staged/"+old_author.PREFIX+suffix))
        guard.capture(a.runtime/(P+"statx_metadata.pseudo"))
        _,metadata=regen("metadata",a.runtime/(P+"author_statx_metadata.py"))
        for suffix in (".hepta","_composition.json"):
            name="public_process_statx_metadata_v1"+suffix
            assert guard.capture(metadata/name)==guard.capture(a.runtime/(P+"staged/"+name))
        for name in ("scripts/hia_native_loader.py","native/public_hia_service_compiler.json",T+"qualify_controller_startup.py"):
            guard.capture(a.runtime/name)
        cm_path=a.runtime/"scripts/public_hia_service_compiler.py"
        cm=support.module("legacy_helpers_full_compiler",cm_path,guard.capture(cm_path))
        compiler=cm.CurrentServiceCompiler(a.runtime,a.hepta,a.cold,a.output)
        guard.capture(a.output/"COMPILER_ADMISSION.json")
        sources={name:a.runtime/P/relative for name,relative in support.SOURCES.items()}
        sources.update(sha256=a.hepta/"examples/hia_bootstrap/sha256.hepta",
            status_helpers=old/(old_author.PREFIX+".hepta"),metadata=metadata/"public_process_statx_metadata_v1.hepta",
            legacy_helpers=own/(author.PREFIX+".hepta"))
        components={}
        for name,path in sources.items():
            raw=guard.capture(path);manifest=compiler.compile("legacy-helpers-"+name,path)
            meta=json.loads(guard.capture(manifest));image=guard.capture(manifest.parent/meta["image"])
            assert guard.capture(manifest.parent/meta["source"])==raw
            assert meta["source_sha256"]==support.pin(raw)["sha256"] and meta["image_sha256"]==support.pin(image)["sha256"]
            assert json.loads(guard.capture(manifest.parent/"build.json"))["compiler_dependency"]==compiler.identity
            guard.tree(manifest.parent)
            components[name]=dict(source_path=str(path),source=support.pin(raw),manifest=str(manifest.relative_to(a.output)),
                manifest_identity=support.pin(guard.capture(manifest)),image_identity=support.pin(image))
            print(json.dumps(dict(compiled=name,image=components[name]["image_identity"])),flush=True)
        mechanical=carrier(a,guard,commands,support)
        compiler._recheck()
        construction=dict(schema=report["schema"],status="PASS",components=components,
            compiler_admission=support.pin(guard.capture(a.output/"COMPILER_ADMISSION.json")),mechanical=mechanical,
            original_authors_regenerated_byte_exact=True,helper_behavior_qualified=False,public_route_qualified=False)
        support.write(a.output/"CONSTRUCTION.json",construction);guard.capture(a.output/"CONSTRUCTION.json")
        reader,proof=support.loader(a.runtime,guard);images=reader.load_images(a.runtime,a.output)
        assert set(images)==set(components) and len(images)==8
        actual={name:ctypes.string_at(image._address,image._size) for name,image in images.items()}
        assert all(support.pin(raw)==components[name]["image_identity"] for name,raw in actual.items())
        support.write(a.output/"COMMANDS.json",commands.rows);guard.capture(a.output/"COMMANDS.json")
        assert json.loads((a.output/"COMMANDS.json").read_bytes())==commands.rows
        compiler._recheck()
        for name,image in images.items():assert ctypes.string_at(image._address,image._size)==actual[name],name
        guard.recheck()
        report.update(status="PASS",components=components,mechanical=mechanical,selected_original_loader=proof,
            complete_original_cold_admission=True,actual_images_terminal_reread=True,all_inputs_terminal_reread=True,
            qualification_inputs=guard.identities(),construction=support.pin(guard.capture(a.output/"CONSTRUCTION.json")))
    except BaseException:
        report["traceback"]=traceback.format_exc();raise
    finally:
        for image in images.values():image.close()
        report["elapsed_seconds"]=time.monotonic()-start;support.write(a.output/"RESULT.json",report)
        print(json.dumps(dict(status=report["status"],elapsed_seconds=report["elapsed_seconds"],helper_behavior_qualified=False)),flush=True)

if __name__=="__main__":
    sys.dont_write_bytecode=True
    main()
