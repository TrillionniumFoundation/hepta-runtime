#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Normally compile the complete direct legacy status owner and unchanged leaves."""
import argparse
import ctypes
import hashlib
import json
import mmap
import os
from pathlib import Path
import sys
import time
import traceback

SUPPORT_SHA="834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60"
P="authoring/public_process_v1/"
T="tests/hia_native/public_process_observation/"

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","rust-std","source","authored","status5-source","status5-authored","status-source","read-source","helper-source","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    a=parser.parse_args()
    for name in ("runtime","hepta","cold","rust_std","source","authored","status5_source","status5_authored","status_source","read_source","helper_source"):
        setattr(a,name,getattr(a,name).resolve(strict=True))
    a.output=a.output.absolute();a.output.mkdir(mode=0o700);os.umask(0o022)
    start=time.monotonic();images={}
    report=dict(schema="hepta.runtime.observation-legacy-status-owner-build.v1",status="FAIL",
                public_route_qualified=False,full_status_behavior_qualified=False)
    from types import ModuleType
    support_path=a.status5_source/"status_helpers_native_support.py"
    support_raw=support_path.read_bytes()
    assert hashlib.sha256(support_raw).hexdigest()==SUPPORT_SHA
    support=ModuleType("status_owner_build_support");support.__file__=str(support_path)
    exec(compile(support_raw,str(support_path),"exec",dont_inherit=True),support.__dict__)
    guard=support.Guard();commands=support.Commands(a.output,guard)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode
        guard.capture(support_path);guard.capture(Path(__file__))
        guard.capture(Path(sys.executable).resolve(strict=True))
        for name in ("author_observation_legacy_status_owner.py","observation_legacy_status_owner.pseudo",
                     "observation_legacy_status_owner_native_bridge.S","observation_legacy_status_owner_native_bridge.h",
                     "observation_legacy_status_owner_projection.py","observation_legacy_status_native_projection.py"):
            guard.capture(a.source/name)
        author=support.module("status_owner_bound_author",a.source/"author_observation_legacy_status_owner.py",
                              guard.capture(a.source/"author_observation_legacy_status_owner.py"))
        prior_modules=[]
        for name,root,filename,digest in (
            ("status",a.status_source,"author_observation_status_owner.py",author.OLD_STATUS),
            ("read",a.read_source,"author_observation_legacy_read_owner.py",author.OLD_READ)):
            path=root/filename;raw=guard.capture(path)
            assert support.pin(raw)["sha256"]==digest
            previous=support.module("legacy_status_builder_previous_"+name,path,raw);prior_modules.append(previous)
            for relative,pin in previous.REFERENCES.items():
                assert support.pin(guard.capture(a.runtime/relative))["sha256"]==pin,relative
            for relative,pin in previous.STANDARD.items():
                assert support.pin(guard.capture(a.rust_std/relative))["sha256"]==pin,relative
        guard.capture(a.status_source/"observation_status_owner.pseudo")
        guard.capture(a.read_source/"observation_legacy_read_owner.pseudo")
        guard.capture(a.rust_std/"io/error.rs")
        for name in ("observation_legacy_status_helpers.pseudo","observation_legacy_status_helpers_native_bridge.h",
                     "observation_legacy_status_helpers_native.c"):
            guard.capture(a.helper_source/name)
        for path in ("Cargo.toml","Cargo.lock","scripts/hia_native_loader.py","native/public_hia_service_compiler.json",
                     T+"qualify_controller_startup.py",T+"qualify_startup_carrier.py",T+"qualify_controller_role_file.py",
                     T+"qualify_binding.py",T+"qualify_schedule.py",T+"qualify_terminal.py",T+"qualify_lifecycle.py",
                     "src/mcp/hia_contract.rs","src/mcp/hia_tool_catalog.json"):
            guard.capture(a.runtime/path)
        for path in ("fs.rs","os/fd/owned.rs","sys/fd/unix.rs"):
            guard.capture(a.rust_std/path)
        def regen(label,path,expected,extra=()):
            raw=guard.capture(path)
            generated=a.output/("regenerated-"+label)
            commands.run("normal-author-"+label,[sys.executable,"-I","-B",path,
                "--runtime",a.runtime,"--hepta",a.hepta,*extra,"--output",generated],timeout=180)
            expected={p.name:guard.capture(p) for p in expected}
            assert {p.name for p in generated.iterdir()}==set(expected),(label,list(generated.iterdir()))
            for name,body in expected.items():
                assert guard.capture(generated/name)==body,(label,name)
            guard.tree(generated)
            return generated
        expected=[a.authored/(author.PREFIX+suffix) for suffix in (".hepta",".pseudo","_composition.json")]
        assert {p.name for p in a.authored.iterdir()}=={p.name for p in expected}
        own=regen("status-owner",a.source/"author_observation_legacy_status_owner.py",expected,
                  ("--rust-std",a.rust_std,"--status-source",a.status_source,"--read-source",a.read_source,
                   "--helper-source",a.helper_source))
        s5author=support.module("status_owner_status5_author",a.status5_source/"author_observation_status_helpers.py",
                               guard.capture(a.status5_source/"author_observation_status_helpers.py"))
        for path,digest in s5author.REFERENCES.items():
            assert support.pin(guard.capture(a.runtime/path))["sha256"]==digest,path
        for path,digest in s5author.STANDARD.items():
            assert support.pin(guard.capture(a.rust_std/path))["sha256"]==digest,path
        guard.capture(a.status5_source/"observation_status_helpers.pseudo")
        status5=regen("status5",a.status5_source/"author_observation_status_helpers.py",
            [a.status5_authored/(s5author.PREFIX+suffix) for suffix in (".hepta",".pseudo","_composition.json")],
            ("--rust-std",a.rust_std))
        for name in ("schedule","terminal","lifecycle"):
            path=a.runtime/(P+"author_observation_"+name+".py")
            module=support.module("status_owner_original_"+name,path,guard.capture(path))
            pins=getattr(module,"PINS",getattr(module,"REFERENCES",{}))
            assert pins
            for relative,digest in pins.items():
                assert support.pin(guard.capture(a.runtime/relative))["sha256"]==digest,relative
            guard.capture(a.runtime/(P+"observation_"+name+".pseudo"))
            prefix="public_process_observation_"+name+"_v1"
            regen(name,path,[a.runtime/(P+"staged/"+prefix+suffix) for suffix in (".hepta","_composition.json")])
        helper=a.runtime/(P+"author_helper_process.py")
        helper_module=support.module("status_owner_original_helper_author",helper,guard.capture(helper))
        for name in ("helper_process_owner.pseudo","helper_process_registry.pseudo","helper_process_shutdown.pseudo",
                     "helper_process_common.pseudo","helper_process_diagnostic.pseudo","helper_process_native_bridge.S",
                     "helper_process_native_bridge.h","helper_process_carrier.h","borrowed_bytes_carrier.h"):
            guard.capture(a.runtime/(P+name))
        # The author binds the complete original Rust and standard-library
        # authorities. Capture that complete dictionary before normal execution.
        for field in ("PINS","REFERENCES"):
            for relative,digest in getattr(helper_module,field,{}).items():
                assert support.pin(guard.capture(a.runtime/relative))["sha256"]==digest,relative
        for row in helper_module.AUTHORITIES["rust_std"]:
            assert row["name"].startswith("std/src/")
            guard.capture(a.rust_std/row["name"][8:],dict(bytes=row["bytes"],sha256=row["sha256"]))
        helpers=regen("helper",helper,[a.runtime/(P+"staged/public_process_helper_process_"+role+"_v1"+suffix)
            for role in ("registry","owner","shutdown","diagnostic") for suffix in (".hepta","_composition.json")])
        compiler_path=a.runtime/"scripts/public_hia_service_compiler.py"
        cm=support.module("status_owner_original_compiler",compiler_path,guard.capture(compiler_path))
        compiler=cm.CurrentServiceCompiler(a.runtime,a.hepta,a.cold,a.output)
        guard.capture(a.output/"COMPILER_ADMISSION.json")
        sources={"owner":own/(author.PREFIX+".hepta"),"status_helpers":status5/(s5author.PREFIX+".hepta")}
        for name in ("schedule","terminal","lifecycle"):
            sources[name]=a.runtime/(P+"staged/public_process_observation_"+name+"_v1.hepta")
        sources.update(value=a.runtime/"native/serde_json_span.hepta",error=a.runtime/"native/serde_error.hepta",
                       errno=a.runtime/"native/public_process_original_errno_v1.hepta")
        for role in ("registry","owner","shutdown","diagnostic"):
            sources["helper_"+role]=helpers/("public_process_helper_process_"+role+"_v1.hepta")
        for name,relative in support.SOURCES.items():
            sources[name]=a.runtime/P/relative
        sources["sha256"]=a.hepta/"examples/hia_bootstrap/sha256.hepta"
        sources["worker"]=a.hepta/"examples/hia_bootstrap/worker_prepare.hepta"
        sources["receipt"]=a.hepta/"examples/hia_bootstrap/job_terminal_receipt.hepta"
        components={}
        for name,path in sources.items():
            raw=guard.capture(path)
            manifest=compiler.compile("legacy-status-owner-"+name,path)
            metadata=json.loads(guard.capture(manifest))
            assert guard.capture(manifest.parent/metadata["source"])==raw
            image=guard.capture(manifest.parent/metadata["image"])
            assert metadata["source_sha256"]==support.pin(raw)["sha256"]
            assert metadata["image_sha256"]==support.pin(image)["sha256"]
            assert json.loads(guard.capture(manifest.parent/"build.json"))["compiler_dependency"]==compiler.identity
            guard.tree(manifest.parent)
            components[name]=dict(source_path=str(path),source=support.pin(raw),
                manifest=str(manifest.relative_to(a.output)),manifest_identity=support.pin(guard.capture(manifest)),
                image_identity=support.pin(image))
            print(json.dumps(dict(compiled=name,image=components[name]["image_identity"])),flush=True)
        compiler._recheck()
        construction=dict(schema=report["schema"],status="PASS",components=components,
            source_inputs=guard.identities(),compiler_admission=support.pin(guard.capture(a.output/"COMPILER_ADMISSION.json")),
            original_authors_regenerated_byte_exact=True,public_route_qualified=False,
            full_status_behavior_qualified=False)
        support.write(a.output/"CONSTRUCTION.json",construction);guard.capture(a.output/"CONSTRUCTION.json")
        reader,proof=support.loader(a.runtime,guard)
        images=reader.load_images(a.runtime,a.output)
        loaded={}
        for name,image in images.items():
            loaded[name]=ctypes.string_at(image._address,image._size)
            assert support.pin(loaded[name])==components[name]["image_identity"],name
        support.write(a.output/"COMMANDS.json",commands.rows);guard.capture(a.output/"COMMANDS.json")
        assert json.loads((a.output/"COMMANDS.json").read_bytes())==commands.rows
        compiler._recheck()
        for name,image in images.items():
            assert ctypes.string_at(image._address,image._size)==loaded[name],name
        guard.recheck()
        report.update(status="PASS",components=components,selected_original_loader=proof,
            complete_original_cold_admission=True,actual_images_terminal_reread=True,
            all_inputs_terminal_reread=True,qualification_inputs=guard.identities(),
            construction=support.pin(guard.capture(a.output/"CONSTRUCTION.json")))
    except BaseException:
        report["traceback"]=traceback.format_exc()
        raise
    finally:
        for image in images.values():image.close()
        report["elapsed_seconds"]=time.monotonic()-start
        support.write(a.output/"RESULT.json",report)
        print(json.dumps(dict(status=report["status"],elapsed_seconds=report["elapsed_seconds"],
                              full_status_behavior_qualified=False)),flush=True)
if __name__=="__main__":
    sys.dont_write_bytecode=True
    main()
