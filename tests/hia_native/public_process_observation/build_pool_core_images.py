#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Normal 6056 construction of Core/retained validation plus raw transports."""
import argparse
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

SUPPORT="834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60"
P="authoring/public_process_v1/"

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("bundle","support","runtime","hepta","cold","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    a=parser.parse_args()
    for name,value in vars(a).items():setattr(a,name,value.absolute() if name=="output" else value.resolve(strict=True))
    a.output.mkdir(mode=0o700);os.umask(0o022)
    temp=a.output/"tmp";temp.mkdir(mode=0o700);os.environ["TMPDIR"]=str(temp)
    raw=a.support.read_bytes();assert hashlib.sha256(raw).hexdigest()==SUPPORT
    support=ModuleType("pool_core_build_custody");support.__file__=str(a.support)
    exec(compile(raw,str(a.support),"exec",dont_inherit=True),support.__dict__)
    guard=support.Guard();commands=support.Commands(a.output,guard);start=time.monotonic()
    result=dict(schema="hepta.runtime.pool-core-native-images.v1",status="FAIL",core_behavior_qualified=False,
        real_profile_root_agent_composition_qualified=False,public_pool_qualified=False,shared_query_coordination_qualified=False)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        guard.capture(a.support);guard.capture(Path(__file__));guard.capture(Path(sys.executable).resolve(strict=True))
        bundle=json.loads(guard.capture(a.bundle))
        assert bundle["schema"]=="hepta.runtime.pool-core-source-bundle.v1"
        source=a.output/"source";source.mkdir(mode=0o700)
        for name,row in bundle["files"].items():
            assert not Path(name).is_absolute() and ".." not in Path(name).parts
            raw=row["text"].encode();assert support.pin(raw)==row["identity"]
            target=source/name;target.parent.mkdir(parents=True,exist_ok=True)
            with target.open("xb") as stream:stream.write(raw)
            target.chmod(0o644);guard.capture(target)
        assert guard.capture(source/"build_pool_core_images.py")==guard.capture(Path(__file__))
        projection_path=source/"pool_validation_native_projection.py"
        projection=support.module("core_validation_transport_projection",projection_path,guard.capture(projection_path))
        rawc=guard.capture(a.runtime/(P+"pool_validation_carrier.c"))
        rawh=guard.capture(a.runtime/(P+"pool_validation_carrier.h"))
        c,h,proof=projection.derive(rawc,rawh)
        assert c==guard.capture(source/"pool_validation_native_bridge.c")
        assert h==guard.capture(source/"pool_validation_native_bridge.h")
        support.write(a.output/"VALIDATION_PROJECTION.json",proof);guard.capture(a.output/"VALIDATION_PROJECTION.json")
        root_projection_path=source/"pool_core_root_projection.py"
        root_projection=support.module("core_root_accessor_projection",root_projection_path,guard.capture(root_projection_path))
        root_c,root_proof=root_projection.derive(guard.capture(source/"pool_private_root_native_bridge.c"))
        root_path=source/"pool_core_root_accessor.c";root_path.write_bytes(root_c);guard.capture(root_path)
        assert {p.name for p in source.iterdir()}==set(bundle["files"])|{"pool_core_root_accessor.c"}
        guard.tree(source)
        support.write(a.output/"ROOT_PROJECTION.json",root_proof);guard.capture(a.output/"ROOT_PROJECTION.json")
        authored=a.output/"authored";authored.mkdir()
        members={}
        for role,stem in (("core","pool_core_verification"),("validation","pool_validation")):
            path=source/("author_"+stem+".py")
            author=support.module("core_author_"+role,path,guard.capture(path))
            pins=getattr(author,"PINS",getattr(author,"REFERENCES",None));assert isinstance(pins,dict)
            for name,digest in pins.items():assert support.pin(guard.capture(a.runtime/name))["sha256"]==digest
            first=author.derive(a.runtime,a.hepta);second=author.derive(a.runtime,a.hepta);assert first==second
            target=authored/(role+".hepta");target.write_bytes(first[0]);target.with_suffix(".json").write_bytes(first[1])
            guard.capture(target);guard.capture(target.with_suffix(".json"));members[role]=target
            if role=="validation":
                old=a.runtime/(P+"staged/public_process_pool_validation_v1.hepta")
                assert guard.capture(old)==first[0]
        compiler_path=a.runtime/"scripts/public_hia_service_compiler.py"
        compiler_module=support.module("core_normal_service_compiler",compiler_path,guard.capture(compiler_path))
        compiler=compiler_module.CurrentServiceCompiler(a.runtime,a.hepta,a.cold,a.output)
        components={}
        for role,path in members.items():
            raw=guard.capture(path);manifest=compiler.compile("pool-core-"+role,path)
            data=json.loads(guard.capture(manifest));image=manifest.parent/data["image"]
            assert guard.capture(manifest.parent/data["source"])==raw
            assert data["source_sha256"]==support.pin(raw)["sha256"]
            assert data["image_sha256"]==support.pin(guard.capture(image))["sha256"]
            assert json.loads(guard.capture(manifest.parent/"build.json"))["compiler_dependency"]==compiler.identity
            guard.tree(manifest.parent)
            components[role]=dict(source=str(path),source_identity=support.pin(raw),manifest=str(manifest),
                manifest_identity=support.pin(guard.capture(manifest)),image=str(image),image_identity=support.pin(guard.capture(image)))
        tools={name:Path(shutil.which(name)).resolve(strict=True) for name in ("cc","as","ld","nm","objcopy","readelf")}
        for name,path in tools.items():guard.capture(path);commands.run("version-"+name,[path,"--version"],timeout=30)
        for name in ("cc1","collect2"):
            output=commands.run("actual-"+name,[tools["cc"],"-print-prog-name="+name],timeout=30)
            guard.capture(Path(output.decode().strip()).resolve(strict=True))
        flags=["-std=c11","-O2","-ffreestanding","-fno-builtin","-fPIC","-fno-stack-protector","-fno-asynchronous-unwind-tables",
            "-fno-unwind-tables","-fno-ident","-fno-tree-loop-distribute-patterns","-fno-tree-slp-vectorize","-Wall","-Wextra","-Werror","-Wno-unused-function"]
        translations={}
        for stem in ("pool_validation_native_bridge","pool_core_verification_native_bridge","pool_core_root_accessor"):
            path=source/(stem+".c")
            dep=commands.run(stem+"-dependencies",[tools["cc"],"-M","-MT","hia_input",path],timeout=30).decode().replace("\\\n"," ")
            assert dep.startswith("hia_input:")
            for name in shlex.split(dep.split(":",1)[1]):guard.capture(Path(name).resolve(strict=True))
            extra=["-ffunction-sections"] if stem=="pool_core_root_accessor" else []
            first=a.output/(stem+".S");replay=a.output/(stem+".replay.S")
            for number,target in enumerate((first,replay)):
                commands.run(stem+"-compile-"+str(number),[tools["cc"],*flags,*extra,"-S",path,"-o",target],timeout=60);guard.capture(target)
            assert guard.capture(first)==guard.capture(replay)
            obj=a.output/(stem+".o")
            commands.run(stem+"-assemble",[tools["as"],"--64","-o",obj,first],timeout=30);guard.capture(obj)
            translations[stem]=dict(source=support.pin(guard.capture(path)),assembly=str(first),compiler_output=support.pin(guard.capture(first)),
                object=str(obj),object_identity=support.pin(guard.capture(obj)),replay_identical=True)
        getter=a.output/"pool_core_root_getter.elf"
        commands.run("root-getter-closure",[tools["ld"],"--gc-sections","-e","runtime_pool_private_root_core_identity_native","-Ttext=0",
            "-o",getter,a.output/"pool_core_root_accessor.o"],timeout=30);guard.capture(getter)
        assert not commands.run("root-getter-undefined",[tools["nm"],"-u",getter],timeout=30).strip()
        symbols=commands.run("root-getter-symbols",[tools["nm"],"--defined-only",getter],timeout=30)
        assert {line.split()[-1] for line in symbols.decode().splitlines()}=={
            "runtime_pool_private_root_core_identity_native","__bss_start","_edata","_end"}
        assert sum(line.endswith(" T runtime_pool_private_root_core_identity_native") for line in symbols.decode().splitlines())==1
        getter_text=a.output/"pool_core_root_getter.text"
        commands.run("root-getter-text",[tools["objcopy"],"-O","binary","--only-section=.text",getter,getter_text],timeout=30)
        getter_raw=guard.capture(getter_text);assert getter_raw
        assert b"There are no relocations" in commands.run("root-getter-relocations",[tools["readelf"],"-rW",getter],timeout=30)
        getter_assembly=a.output/"pool_core_root_getter.S"
        getter_assembly.write_text(".intel_syntax noprefix\n.text\n.global runtime_pool_private_root_core_identity_native\n.hidden runtime_pool_private_root_core_identity_native\nruntime_pool_private_root_core_identity_native:\n.byte "+",".join(str(b) for b in getter_raw)+"\n.section .note.GNU-stack,\"\",@progbits\n")
        guard.capture(getter_assembly)
        compiler._recheck()
        for module in tuple(sys.modules.values()):
            filename=getattr(module,"__file__",None)
            if filename and Path(filename).is_file():
                path=Path(filename).resolve(strict=True)
                if path.is_relative_to(a.runtime) or path.is_relative_to(a.hepta) or path.is_relative_to(source):guard.capture(path)
        guard.tree(source)
        support.write(a.output/"COMMANDS.json",commands.rows)
        assert json.loads(guard.capture(a.output/"COMMANDS.json"))==commands.rows
        guard.capture(a.output/"COMPILER_ADMISSION.json");guard.recheck()
        result.update(status="PASS",components=components,translations=translations,source=str(source),
            getter_assembly=str(getter_assembly),getter_identity=support.pin(guard.capture(getter_assembly)),
            full_original_root_tu_inverse=True,unchanged_original_validation_hia=True,
            runtime=str(a.runtime),hepta=str(a.hepta),cold=str(a.cold),inputs=guard.identities(),all_inputs_terminal_reread=True)
    except BaseException:result["traceback"]=traceback.format_exc();raise
    finally:
        result["elapsed_seconds"]=time.monotonic()-start
        support.write(a.output/"RESULT.json",result)
        print(json.dumps(dict(status=result["status"],elapsed=result["elapsed_seconds"])),flush=True)

if __name__=="__main__":
    sys.dont_write_bytecode=True
    main()
