#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the original configured SSH argv and opaque observation input in HIA."""
import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType

HERE=Path(__file__).resolve().parent
PINS={
    "authoring/public_publication_v1/source_support.py":"2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "native/public_read_wire.hepta":"0f2ae0b6e5df9c81366a52f19f6087b848ddcd2cf4c78b13b886406339d69d5a",
    "native/public_read_wire_composition.json":"0fa78caa7b24bf5a3c6128ca7816ce821544bce3d0f168f044f7cb7ec6008bb7",
    "src/mcp/runtime/ssh.rs":"4967d444813acebf1b716713528df63a55e34907041662dfd13e7743b7cea063",
}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args()
    originals={name:(args.runtime/name).read_bytes() for name in PINS}
    for name,expected in PINS.items():
        if hashlib.sha256(originals[name]).hexdigest()!=expected:
            raise ValueError("Original direct SSH authority differs: "+name)
    support_name="authoring/public_publication_v1/source_support.py"
    support=ModuleType("observation_direct_command_author_support")
    exec(compile(originals[support_name],str(args.runtime/support_name),"exec"),support.__dict__)
    source=originals["native/public_read_wire.hepta"]
    record=json.loads(originals["native/public_read_wire_composition.json"])
    support.require(record["source"]==support.identity(source),"Original wire source/composition differ")
    imports={name:record["aliases"][name] for name in
             ("load","put","contains_nul","literal_size","literal_argument")}
    constants=dict(INVALID=0xffffffff,SHORT=0xfffffffe,GROW=0xffffffd0,MAXIMUM=0xffff0000)
    constants.update({name:support.WORD(value) for name,value in (
        ("REQUEST","PJODCQ01"),("RESPONSE","PJODCR01"),
        ("COMMAND","HSDCMD01"),("GROW_REQUEST","HGRWS002"))})
    pseudo=(HERE/"observation_direct_command.pseudo").read_bytes()
    raw,aliases,composition=support.compile_new(support.tools(args.hepta),source,imports,pseudo.decode(),
        constants,"runtime_public_process_direct_command_v1")
    support.require(all((args.runtime/name).read_bytes()==body for name,body in originals.items()),
                    "Original direct SSH authority changed")
    composition.update(schema="hepta.runtime.public-process.direct-command-author.v1",aliases=aliases,
        author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo),
        original_references={name:support.identity(body) for name,body in originals.items()},
        original_ssh_argument_functions_retained=True,environment_bytes_inherited=True,
        deadline_established_here=False,public_command_capability=False,public_route_qualified=False)
    args.output.mkdir(parents=True)
    prefix=args.output/"public_process_observation_direct_command_v1"
    prefix.with_suffix(".hepta").write_bytes(raw)
    prefix.with_name(prefix.name+"_composition.json").write_bytes(support.ENCODE(composition))
    print(json.dumps(dict(source=composition["source"],functions=composition["functions"],
                         blocks=composition["blocks"],operations=composition["operations"]),sort_keys=True))

if __name__=="__main__":main()
