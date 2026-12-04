#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the exact UTF-8, universal-newline and Unicode-strip observation owner."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
ORIGINAL={"bytes":21176,"sha256":"be9416a05d0a48ae63665ff3d2cca6f84bb4fb7231e8159754dba0d66b396aa2"}
def outputs(runtime,hepta):
    r=runtime.resolve(strict=True)
    spec=importlib.util.spec_from_file_location("host_observation_text_support",r/"authoring/public_publication_v1/source_support.py")
    support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
    source=(r/"src/mcp/runtime/inspect.rs").read_bytes()
    support.require(support.identity(source)==ORIGINAL,"Complete original inspection owner differs")
    blocks={}
    for name in ("HARDWARE_CODE","NETWORK_CODE"):
        marker=("const "+name+': &str = r#"').encode()
        start=source.index(marker)+len(marker);end=source.index(b'"#;',start)
        blocks[name]=support.identity(source[start:end])
    pseudo=(HERE/"text.pseudo").read_text()
    imported=(r/"native/binary_call_plan.hepta").read_bytes()
    raw,names,proof=support.compile_new(support.tools(hepta),imported,
        {"load":"f1","get":"f2","put":"f3"},pseudo,
        {"REQUEST":support.WORD("HOBTRQ01"),"RESPONSE":support.WORD("HOBTRS01"),
         "INVALID":0xffffffff,"SHORT":0xfffffffe},"runtime_host_observation_text")
    proof.update(schema="hepta.runtime.host-observation-text.author.v1",aliases=names,
        complete_original_inspection=ORIGINAL,original_blocks=blocks,
        modes={"1":"UTF-8 replacement decoding","2":"strict UTF-8 decoding"},
        universal_newlines=True,complete_unicode_strip=True,
        command_execution_qualified=False,hardware_network_public_qualified=False,
        author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()))
    return {"host_observation_text.hepta":raw,
            "host_observation_text_composition.json":support.ENCODE(proof)},proof
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","output"):p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args();files,proof=outputs(a.runtime,a.hepta)
    a.output.mkdir(parents=True,exist_ok=False)
    for name,raw in files.items():(a.output/name).write_bytes(raw)
    print(json.dumps({k:proof[k] for k in ("source","functions","blocks","operations")},sort_keys=True))
if __name__=="__main__":main()
