#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build one native observation and its original command/JSON owners normally."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
import preflight_native_support as support

P,T=support.P,support.T
AUTHORS=("materialize","native_operation","direct_command")
COMPONENTS={
    "operation":P+"staged/public_process_observation_native_operation_v1.hepta",
    "materialize":P+"staged/public_process_observation_materialize_v1.hepta",
    "command":P+"staged/public_process_observation_direct_command_v1.hepta",
    "result":"native/public_read_transport_result.hepta",
    "value":"native/serde_json_span.hepta",
    "error":"native/serde_error.hepta",
}
SOURCES={T+"build_observation_native_operation.py",T+"preflight_native_support.py",
    "authoring/public_publication_v1/source_support.py","native/extract_body_adapter.hepta",
    "native/extract_body_adapter_composition.json","native/public_read_wire.hepta",
    "native/public_read_wire_composition.json","src/mcp/runtime/ssh.rs",
    "src/mcp/runtime/native_jobs.rs",P+"observation_prepare.pseudo",
    "native/public_read_transport_result_composition.json",*COMPONENTS.values()}
for name in AUTHORS:
    SOURCES.update({P+"author_observation_"+name+".py",P+"observation_"+name+".pseudo",
        P+"staged/public_process_observation_"+name+"_v1.hepta",
        P+"staged/public_process_observation_"+name+"_v1_composition.json"})

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args()
    for name in ("runtime","hepta","cold"):
        setattr(args,name,getattr(args,name).resolve(strict=True))
    args.output=args.output.absolute();args.output.mkdir()
    guard=support.Guard();guard.capture(Path(__file__));guard.capture(Path(support.__file__))
    assert guard.capture(Path(__file__))==guard.capture(args.runtime/(T+Path(__file__).name))
    assert guard.capture(Path(support.__file__))==guard.capture(args.runtime/(T+"preflight_native_support.py"))
    sources={name:support.pin(guard.capture(args.runtime/name)) for name in sorted(SOURCES)}
    closure=support.python_closure(args.runtime,[args.runtime/(P+"author_observation_"+name+".py")
        for name in AUTHORS]+[args.runtime/"scripts/public_hia_service_compiler.py"],guard)
    build=support.Build(args.output,guard)
    sys.path.insert(0,str(args.runtime/"scripts"))
    from public_hia_service_compiler import CurrentServiceCompiler
    compiler=CurrentServiceCompiler(args.runtime,args.hepta,args.cold,args.output)
    admission=support.pin(guard.capture(args.output/"COMPILER_ADMISSION.json"))
    regenerated={}
    for name in AUTHORS:
        generated=args.output/("author-"+name)
        build.run("regenerate-"+name,[sys.executable,"-I","-B",args.runtime/(P+"author_observation_"+name+".py"),
            "--runtime",args.runtime,"--hepta",args.hepta,"--output",generated],300)
        stem="public_process_observation_"+name+"_v1"
        names={stem+".hepta",stem+"_composition.json"}
        assert {path.name for path in generated.iterdir()}==names
        for member in names:
            assert guard.capture(generated/member)==guard.capture(args.runtime/(P+"staged/"+member))
        regenerated[name]=sorted(names)
    rows={}
    for name,source in COMPONENTS.items():
        manifest=compiler.compile("observation-native-"+name,args.runtime/source)
        meta=json.loads(guard.capture(manifest));image=support.member(manifest.parent,meta["image"])
        row=dict(source_path=source,source=sources[source],manifest=str(manifest.relative_to(args.output)),
            manifest_identity=support.pin(manifest.read_bytes()),image_identity=support.pin(guard.capture(image)))
        assert meta["source_sha256"]==row["source"]["sha256"] and meta["image_sha256"]==row["image_identity"]["sha256"]
        assert meta["compiler_commit"]==compiler.authority["source_identity"]["commit"]
        assert meta["compiler_sha256"]==compiler.authority["compiler"]["sha256"]
        guard.capture(support.member(manifest.parent,meta["source"]),row["source"])
        guard.capture(manifest.parent/"build.json")
        rows[name]=row
    compiler._recheck();build.recheck();guard.recheck()
    report=dict(schema="hepta.runtime.observation-native-operation-build.v1",status="PASS",sources=sources,
        components=rows,compiler_admission=admission,author_regeneration_byte_exact=True,
        author_regeneration_exact_file_sets=regenerated,commands=build.rows,tools=build.selections,
        python_import_sources=closure,actual_loaded_runtime_modules=support.check_loaded_modules(args.runtime,guard),
        qualification_inputs=guard.identities(),all_inputs_terminal_reread=True,
        actual_installed_prepare_executed=False,actual_direct_actor_executed=False,
        global_routes_registered=False,public_route_qualified=False)
    guard.recheck();support.write(args.output/"CONSTRUCTION.json",report)
    print(json.dumps(dict(status="PASS",components=rows,output=str(args.output))),flush=True)

if __name__=="__main__":main()
