#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build the HIA dispatch and unchanged record projection with original cold admission."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
import preflight_native_support as support

P,T=support.P,support.T
STEM="public_process_observation_execution_v1"
SOURCES={P+"author_observation_execution.py",P+"observation_execution.pseudo",
    P+"staged/"+STEM+".hepta",P+"staged/"+STEM+"_composition.json",
    T+"build_observation_execution.py",T+"preflight_native_support.py",
    "authoring/public_publication_v1/source_support.py","native/extract_body_adapter.hepta",
    "native/extract_body_adapter_composition.json","native/public_process_record_v1.hepta",
    "src/mcp/runtime/jobs.rs"}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","output"):
        p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args()
    for name in ("runtime","hepta","cold"):
        setattr(a,name,getattr(a,name).resolve(strict=True))
    a.output=a.output.absolute();a.output.mkdir()
    guard=support.Guard();guard.capture(Path(__file__));guard.capture(Path(support.__file__))
    assert guard.capture(Path(__file__))==guard.capture(a.runtime/(T+Path(__file__).name))
    assert guard.capture(Path(support.__file__))==guard.capture(a.runtime/(T+"preflight_native_support.py"))
    sources={n:support.pin(guard.capture(a.runtime/n)) for n in sorted(SOURCES)}
    closure=support.python_closure(a.runtime,[a.runtime/(P+"author_observation_execution.py"),
        a.runtime/"scripts/public_hia_service_compiler.py"],guard)
    build=support.Build(a.output,guard)
    sys.path.insert(0,str(a.runtime/"scripts"))
    from public_hia_service_compiler import CurrentServiceCompiler
    compiler=CurrentServiceCompiler(a.runtime,a.hepta,a.cold,a.output)
    admission=support.pin(guard.capture(a.output/"COMPILER_ADMISSION.json"))
    generated=a.output/"author-regeneration"
    build.run("author-execution",[sys.executable,"-I","-B",a.runtime/(P+"author_observation_execution.py"),
        "--runtime",a.runtime,"--hepta",a.hepta,"--output",generated],300)
    names={STEM+".hepta",STEM+"_composition.json"}
    assert {path.name for path in generated.iterdir()}==names
    for name in names:
        assert guard.capture(generated/name)==guard.capture(a.runtime/(P+"staged/"+name))
    components={}
    for key,source in (("execution",P+"staged/"+STEM+".hepta"),
                       ("record","native/public_process_record_v1.hepta")):
        manifest=compiler.compile("observation-execution-"+key,a.runtime/source)
        raw=guard.capture(manifest);meta=json.loads(raw)
        image=support.member(manifest.parent,meta["image"])
        row=dict(source_path=source,source=sources[source],manifest=str(manifest.relative_to(a.output)),
            manifest_identity=support.pin(raw),image_identity=support.pin(guard.capture(image)))
        assert meta["source_sha256"]==row["source"]["sha256"] and meta["image_sha256"]==row["image_identity"]["sha256"]
        assert meta["compiler_commit"]==compiler.authority["source_identity"]["commit"]
        assert meta["compiler_sha256"]==compiler.authority["compiler"]["sha256"]
        guard.capture(support.member(manifest.parent,meta["source"]),row["source"])
        guard.capture(manifest.parent/"build.json");components[key]=row
    compiler._recheck();build.recheck();guard.recheck()
    report=dict(schema="hepta.runtime.observation-execution-build.v1",status="PASS",sources=sources,
        components=components,compiler_admission=admission,author_regeneration_byte_exact=True,
        author_regeneration_exact_file_set=sorted(names),commands=build.rows,tools=build.selections,
        python_import_sources=closure,actual_loaded_runtime_modules=support.check_loaded_modules(a.runtime,guard),
        qualification_inputs=guard.identities(),all_inputs_terminal_reread=True,
        real_transport_children_executed=False,global_routes_registered=False,public_route_qualified=False)
    guard.recheck();support.write(a.output/"CONSTRUCTION.json",report)
    print(json.dumps(dict(status="PASS",components=list(components),output=str(a.output))),flush=True)


if __name__=="__main__":main()
