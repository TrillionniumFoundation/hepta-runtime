#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Normally compile the legacy status operation owner and its unchanged original leaves."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import sys
import time
import traceback
from types import ModuleType

SUPPORT_SHA="834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60"
P="authoring/public_process_v1/"
T="tests/hia_native/public_process_observation/"
PREDECESSORS={
    "record":("native/public_process_record_v1.hepta","f0b36c318b3c553f0bd582372d079e7cf901ccd2234b5b43dbb50eaeb8e9dae2"),
    "params":(P+"staged/public_process_observation_params_v1.hepta","0897d404a4085dde52020f72d333fd6c771aae3ac55c22559e486c9d18a31a77"),
    "binding":(P+"staged/public_process_observation_binding_v1.hepta","210cce5d05f43b9b5b29264ab808b46ef16f902f21e4668e54c0cfcd9ec2c485"),
}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","rust-std","source","authored","support","legacy-read-source","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    a=parser.parse_args()
    for name in ("runtime","hepta","cold","rust_std","source","authored","support","legacy_read_source"):
        setattr(a,name,getattr(a,name).resolve(strict=True))
    a.output=a.output.absolute();a.output.mkdir(mode=0o700);os.umask(0o022)
    start=time.monotonic();images={}
    report=dict(schema="hepta.runtime.observation-legacy-status-operation-build.v1",status="FAIL",
                public_route_qualified=False,legacy_status_operation_behavior_qualified=False)
    raw=a.support.read_bytes();assert hashlib.sha256(raw).hexdigest()==SUPPORT_SHA
    support=ModuleType("legacy_status_operation_bound_support");support.__file__=str(a.support)
    exec(compile(raw,str(a.support),"exec",dont_inherit=True),support.__dict__)
    guard=support.Guard();commands=support.Commands(a.output,guard)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        guard.capture(a.support);guard.capture(Path(__file__))
        guard.capture(Path(sys.executable).resolve(strict=True))
        for name in ("author_observation_legacy_status_operation.py","observation_legacy_status_operation.pseudo",
                     "observation_legacy_status_materialize.pseudo","observation_legacy_status_operation_projection.py"):
            guard.capture(a.source/name)
        author=support.module("legacy_status_operation_normal_author",a.source/"author_observation_legacy_status_operation.py",
                              guard.capture(a.source/"author_observation_legacy_status_operation.py"))
        old_author_path=a.legacy_read_source/"author_observation_legacy_read_owner.py"
        old_author_raw=guard.capture(old_author_path)
        assert support.pin(old_author_raw)["sha256"]==author.OLD_AUTHOR
        original=support.module("legacy_status_original_read_author",old_author_path,old_author_raw)
        guard.capture(a.legacy_read_source/"observation_legacy_read_owner.pseudo")
        for path,digest in original.REFERENCES.items():
            assert support.pin(guard.capture(a.runtime/path))["sha256"]==digest,path
        for path,digest in original.STANDARD.items():
            assert support.pin(guard.capture(a.rust_std/path))["sha256"]==digest,path
        for path in ("Cargo.toml","Cargo.lock","scripts/hia_native_loader.py","native/public_hia_service_compiler.json",
                     T+"qualify_controller_startup.py",T+"qualify_binding.py",T+"qualify_legacy_wire.py",
                     T+"qualify_raw_params.py","src/mcp/hia_contract.rs","src/mcp/hia_tool_catalog.json"):
            guard.capture(a.runtime/path)
        def regen(label,path,expected,extra=()):
            guard.capture(path);generated=a.output/("regenerated-"+label)
            commands.run("normal-author-"+label,[sys.executable,"-I","-B",path,
                "--runtime",a.runtime,"--hepta",a.hepta,*extra,"--output",generated],timeout=180)
            expected={p.name:guard.capture(p) for p in expected}
            assert {p.name for p in generated.iterdir()}==set(expected),(label,list(generated.iterdir()))
            for name,body in expected.items():assert guard.capture(generated/name)==body,(label,name)
            guard.tree(generated);return generated
        expected=[a.authored/(prefix+suffix) for prefix in (author.PREFIX,author.MATERIAL,author.TAIL)
                  for suffix in (".hepta",".pseudo","_composition.json")]
        assert {p.name for p in a.authored.iterdir()}=={p.name for p in expected}
        own=regen("legacy-owner",a.source/"author_observation_legacy_status_operation.py",expected,
                  ("--rust-std",a.rust_std,"--legacy-read-source",a.legacy_read_source))
        for name in ("legacy_wire","direct_command"):
            path=a.runtime/(P+"author_observation_"+name+".py")
            module=support.module("legacy_status_operation_original_"+name,path,guard.capture(path))
            for relative,digest in module.PINS.items():
                assert support.pin(guard.capture(a.runtime/relative))["sha256"]==digest,relative
            guard.capture(a.runtime/(P+"observation_"+name+".pseudo"))
            prefix="public_process_observation_"+name+"_v1"
            regen(name,path,[a.runtime/(P+"staged/"+prefix+suffix) for suffix in (".hepta","_composition.json")])
        cm_path=a.runtime/"scripts/public_hia_service_compiler.py"
        cm=support.module("legacy_status_operation_original_compiler",cm_path,guard.capture(cm_path))
        compiler=cm.CurrentServiceCompiler(a.runtime,a.hepta,a.cold,a.output)
        guard.capture(a.output/"COMPILER_ADMISSION.json")
        sources={"owner":own/(author.PREFIX+".hepta"),"materialize":own/(author.MATERIAL+".hepta"),
            "materialize_tail":own/(author.TAIL+".hepta"),
            "wire":a.runtime/(P+"staged/public_process_observation_legacy_wire_v1.hepta"),
            "command":a.runtime/(P+"staged/public_process_observation_direct_command_v1.hepta"),
            "result":a.runtime/"native/public_read_transport_result.hepta",
            "value":a.runtime/"native/serde_json_span.hepta","error":a.runtime/"native/serde_error.hepta"}
        for name,(relative,digest) in PREDECESSORS.items():
            assert support.pin(guard.capture(a.runtime/relative))["sha256"]==digest,relative
            sources[name]=a.runtime/relative
        components={}
        for name,path in sources.items():
            raw=guard.capture(path);manifest=compiler.compile("legacy-status-operation-"+name,path)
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
        construction=dict(schema=report["schema"],status="PASS",components=components,source_inputs=guard.identities(),
            compiler_admission=support.pin(guard.capture(a.output/"COMPILER_ADMISSION.json")),
            original_authors_regenerated_byte_exact=True,public_route_qualified=False,legacy_status_operation_behavior_qualified=False)
        support.write(a.output/"CONSTRUCTION.json",construction);guard.capture(a.output/"CONSTRUCTION.json")
        reader,proof=support.loader(a.runtime,guard);images=reader.load_images(a.runtime,a.output)
        assert set(images)==set(components) and len(images)==11
        actual={name:ctypes.string_at(image._address,image._size) for name,image in images.items()}
        for name,raw in actual.items():assert support.pin(raw)==components[name]["image_identity"],name
        support.write(a.output/"COMMANDS.json",commands.rows);guard.capture(a.output/"COMMANDS.json")
        assert json.loads((a.output/"COMMANDS.json").read_bytes())==commands.rows
        compiler._recheck()
        for name,image in images.items():assert ctypes.string_at(image._address,image._size)==actual[name],name
        guard.recheck()
        report.update(status="PASS",components=components,selected_original_loader=proof,
            complete_original_cold_admission=True,actual_images_terminal_reread=True,all_inputs_terminal_reread=True,
            qualification_inputs=guard.identities(),construction=support.pin(guard.capture(a.output/"CONSTRUCTION.json")))
    except BaseException:
        report["traceback"]=traceback.format_exc();raise
    finally:
        for image in images.values():image.close()
        report["elapsed_seconds"]=time.monotonic()-start;support.write(a.output/"RESULT.json",report)
        print(json.dumps(dict(status=report["status"],elapsed_seconds=report["elapsed_seconds"],legacy_status_operation_behavior_qualified=False)),flush=True)
if __name__=="__main__":
    sys.dont_write_bytecode=True
    main()
