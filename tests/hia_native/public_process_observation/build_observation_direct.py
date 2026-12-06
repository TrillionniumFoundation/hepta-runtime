#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build default observation integration and admit the unchanged original actor."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

def identity(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

def admit_actor(runtime,evidence):
    manifest=json.loads((evidence/"FILES.json").read_bytes())
    for row in manifest["files"]:
        path=evidence/"archive"/row["path"]
        assert path.is_file() and not path.is_symlink()
        assert identity(path.read_bytes())=={key:row[key] for key in ("bytes","sha256")}
    build_path=evidence/"archive/capture/BUILD.json"
    build=json.loads(build_path.read_bytes())
    assert build["status"]=="FINAL_SSH_NATIVE_LIBRARY_BUILD_PASS"
    source=evidence/"archive/recipe-source"
    rows=[]
    for row in build["source"]["files"]:
        current=(runtime/row["path"]).read_bytes()
        assert current==(source/row["path"]).read_bytes()
        assert identity(current)=={key:row[key] for key in ("bytes","sha256")}
        assert hashlib.sha1(b"blob "+str(len(current)).encode()+b"\0"+current).hexdigest()==row["git_blob"]
        rows.append(row)
    assert len(rows)==21
    for name,pin in (
        ("ssh-direct-owner.o",dict(bytes=565456,sha256="137d7d004e6dc0ffaaf9f29528d9d7ffb5879b4a4df2dd085fb0fdddbd324695")),
        ("ssh-direct-owner.elf",dict(bytes=571920,sha256="0fd61a340a62c398cf0f8f00c8d7cf1696fe45a33b69f9bbb46b76375c3cb341")),
    ):
        assert identity((evidence/"archive/capture/native"/name).read_bytes())==pin
    return dict(status="PASS",complete_files=len(manifest["files"]),production_sources=rows,
        original_build=identity(build_path.read_bytes()),
        object=build["object"],object_path=str(evidence/"archive/capture/native/ssh-direct-owner.o"),
        original_workflow_run=44221030467,original_workflow_head="8a6708943d3644ca21bb858087b978104f2b9b7f",
        original_artifact=14389864062,original_artifact_sha256="24d82e2650c13490e149d1d51cd623444e04699a379578406ae7677178aaf31e",
        fresh_actor_build=False,new_caller_qualified=False)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","actor-evidence","output"):
        p.add_argument("--"+name,type=Path,required=True)
    args=p.parse_args()
    runtime=args.runtime.resolve(strict=True);hepta=args.hepta.resolve(strict=True)
    evidence=args.actor_evidence.resolve(strict=True)
    args.output.mkdir()
    before=admit_actor(runtime,evidence)
    author=runtime/"authoring/public_process_v1/author_observation_direct.py"
    sys.path.insert(0,str(author.parent))
    spec=importlib.util.spec_from_file_location("direct_author_regeneration",author)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    raw,composition=module.derive(runtime,hepta)
    direct=author.parent/"staged/public_process_observation_direct_v1.hepta"
    companion=direct.with_name(direct.stem+"_composition.json")
    assert direct.read_bytes()==raw and companion.read_bytes()==composition
    sources={"direct":direct,"transport":runtime/"native/public_read_transport_result.hepta",
             "value":runtime/"native/serde_json_span.hepta","diagnostic":runtime/"native/serde_error.hepta"}
    sys.path.insert(0,str(runtime/"scripts"))
    from public_hia_service_compiler import CurrentServiceCompiler
    compiler=CurrentServiceCompiler(runtime,hepta,args.cold,args.output)
    components={}
    for name,source in sources.items():
        pin=identity(source.read_bytes())
        manifest=compiler.compile("direct-observation-"+name,source)
        meta=json.loads(manifest.read_bytes());image=manifest.parent/meta["image"]
        assert identity(source.read_bytes())==pin and meta["source_sha256"]==pin["sha256"]
        assert identity(image.read_bytes())["sha256"]==meta["image_sha256"]
        components[name]=dict(source=pin,source_path=str(source.relative_to(runtime)),
            manifest=str(manifest.relative_to(args.output)),manifest_identity=identity(manifest.read_bytes()),
            image_identity=identity(image.read_bytes()))
        print(json.dumps(dict(compiled=name,image_bytes=image.stat().st_size)),flush=True)
    assert admit_actor(runtime,evidence)==before
    compiler._recheck()
    receipt=dict(status="PASS",components=components,
        compiler_admission=identity((args.output/"COMPILER_ADMISSION.json").read_bytes()),
        original_actor=before,byte_exact_author_regeneration=True,
        author=identity(author.read_bytes()),builder=identity(Path(__file__).read_bytes()),
        public_route_qualified=False)
    (args.output/"CONSTRUCTION.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
    print(json.dumps(dict(status="PASS",fresh_native_images=4,original_actor_sources=21,
                         exact_author_regeneration=True)),flush=True)

if __name__=="__main__":main()
