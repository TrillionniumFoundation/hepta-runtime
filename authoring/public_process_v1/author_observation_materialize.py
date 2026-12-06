#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compose the original native frame concatenation from a borrowed sealed view."""
import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType

HERE=Path(__file__).resolve().parent
REFERENCES={
    "src/mcp/runtime/native_jobs.rs":"7694bc766af2bdc6f6827ea497e566eafa0c397a8638a4588f0fbd72c1794e56",
    "authoring/public_publication_v1/source_support.py":"2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "native/public_read_wire.hepta":"0f2ae0b6e5df9c81366a52f19f6087b848ddcd2cf4c78b13b886406339d69d5a",
    "native/public_read_wire_composition.json":"0fa78caa7b24bf5a3c6128ca7816ce821544bce3d0f168f044f7cb7ec6008bb7",
    "authoring/public_process_v1/observation_prepare.pseudo":"81cd5c37f6a2e1b481f77c6c4cd80134b952205b75fb446dd1bfef3b4edf678a",
}

def derive(runtime,hepta):
    originals={name:(runtime/name).read_bytes() for name in REFERENCES}
    for name,raw in originals.items():
        if hashlib.sha256(raw).hexdigest()!=REFERENCES[name]:raise ValueError("Original native materialization source differs: "+name)
    support_path=runtime/"authoring/public_publication_v1/source_support.py"
    support=ModuleType("observation_materialize_author_support")
    exec(compile(originals[str(support_path.relative_to(runtime))],str(support_path),"exec"),support.__dict__)
    api=support.tools(hepta)
    original=originals["native/public_read_wire.hepta"]
    composition=json.loads(originals["native/public_read_wire_composition.json"])
    support.require(support.identity(original)==composition["source"],"Original wire image source differs")
    constants=dict(INVALID=0xffffffff,SHORT=0xfffffffe,GROW=0xffffffd0)
    constants.update({name:support.WORD(value) for name,value in {
        "REQUEST":"PJOMQ001","RESPONSE":"PJODCQ01","PREPARED":"PJNPR001",
        "ENVELOPE":"HIAJEX01","GROW_MAGIC":"HGRWS002"}.items()})
    path=HERE/"observation_materialize.pseudo";pseudo=path.read_bytes()
    raw,aliases,proof=support.compile_new(api,original,{"load":"f14","put":"f16"},pseudo.decode(),constants,
        "runtime_public_process_observation_materialize_v1")
    support.require(all((runtime/name).read_bytes()==value for name,value in originals.items()),"Original materialization source changed")
    support.require(path.read_bytes()==pseudo,"Native materialization changed during generation")
    proof.update(schema="hepta.runtime.public-process.observation-materialize-author.v1",aliases=aliases,
        references=REFERENCES,pseudo=support.identity(pseudo),author=support.identity(Path(__file__).read_bytes()),
        original_wire_order=["header","shared-sealed-image","typed-payload"],
        requires_actual_installed_cache_view=True,shared_view_authorized_by_frame_bytes=False,
        image_content_rehashed=False,creates_or_replaces_transport_deadline=False,public_route_qualified=False)
    return raw,support.ENCODE(proof)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","output"):parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args();raw,proof=derive(args.runtime.resolve(strict=True),args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True,exist_ok=False);stem=args.output/"public_process_observation_materialize_v1"
    stem.with_suffix(".hepta").write_bytes(raw)
    stem.with_name(stem.name+"_composition.json").write_bytes(proof)
if __name__=="__main__":main()
