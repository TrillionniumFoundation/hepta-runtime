#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build the observation command HIA through the complete service compiler gate."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
import preflight_native_support as support

P,T=support.P,support.T
STEM="public_process_observation_direct_command_v1"
SOURCES={P+"author_observation_direct_command.py",P+"observation_direct_command.pseudo",
    P+"staged/"+STEM+".hepta",P+"staged/"+STEM+"_composition.json",
    T+"build_observation_direct_command.py",T+"preflight_native_support.py",
    "authoring/public_publication_v1/source_support.py","native/public_read_wire.hepta",
    "native/public_read_wire_composition.json","src/mcp/runtime/ssh.rs"}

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
    closure=support.python_closure(args.runtime,[args.runtime/(P+"author_observation_direct_command.py"),
        args.runtime/"scripts/public_hia_service_compiler.py"],guard)
    build=support.Build(args.output,guard)
    sys.path.insert(0,str(args.runtime/"scripts"))
    from public_hia_service_compiler import CurrentServiceCompiler
    compiler=CurrentServiceCompiler(args.runtime,args.hepta,args.cold,args.output)
    admission=support.pin(guard.capture(args.output/"COMPILER_ADMISSION.json"))
    generated=args.output/"author-regeneration"
    build.run("author-direct-command",[sys.executable,"-I","-B",args.runtime/(P+"author_observation_direct_command.py"),
        "--runtime",args.runtime,"--hepta",args.hepta,"--output",generated],300)
    names={STEM+".hepta",STEM+"_composition.json"}
    assert {path.name for path in generated.iterdir()}==names
    for name in names:
        assert guard.capture(generated/name)==guard.capture(args.runtime/(P+"staged/"+name))
    source=P+"staged/"+STEM+".hepta"
    manifest=compiler.compile("observation-direct-command",args.runtime/source)
    meta=json.loads(guard.capture(manifest));image=support.member(manifest.parent,meta["image"])
    row=dict(source_path=source,source=sources[source],manifest=str(manifest.relative_to(args.output)),
        manifest_identity=support.pin(manifest.read_bytes()),image_identity=support.pin(guard.capture(image)))
    assert meta["source_sha256"]==row["source"]["sha256"] and meta["image_sha256"]==row["image_identity"]["sha256"]
    assert meta["compiler_commit"]==compiler.authority["source_identity"]["commit"]
    assert meta["compiler_sha256"]==compiler.authority["compiler"]["sha256"]
    guard.capture(support.member(manifest.parent,meta["source"]),row["source"])
    guard.capture(manifest.parent/"build.json")
    compiler._recheck();build.recheck();guard.recheck()
    report=dict(schema="hepta.runtime.observation-direct-command-build.v1",status="PASS",sources=sources,
        components=dict(direct_command=row),compiler_admission=admission,
        author_regeneration_byte_exact=True,author_regeneration_exact_file_set=sorted(names),
        commands=build.rows,tools=build.selections,python_import_sources=closure,
        actual_loaded_runtime_modules=support.check_loaded_modules(args.runtime,guard),
        qualification_inputs=guard.identities(),all_inputs_terminal_reread=True,
        actor_constructed=False,actor_executed=False,public_route_qualified=False)
    guard.recheck();support.write(args.output/"CONSTRUCTION.json",report)
    print(json.dumps(dict(status="PASS",component=row,output=str(args.output))),flush=True)

if __name__=="__main__":main()
