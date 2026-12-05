#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Derive the separately budgeted HIA terminal durability barrier."""
import argparse
import ast
import json
from pathlib import Path
from types import ModuleType

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]

def load(name,path,raw):
    module=ModuleType(name)
    module.__file__=str(path)
    exec(compile(raw,str(path),"exec"),module.__dict__)
    return module

def functions(raw,names):
    source=raw.decode()
    nodes={f.name:ast.get_source_segment(source,f) for f in ast.parse(source).body if isinstance(f,ast.FunctionDef)}
    return [nodes[name] for name in names]

def derive(hepta,output):
    paths={
        "author":HERE/"author_durability.py", "policy":HERE/"durability.pseudo",
        "coordinator_author":HERE/"author.py", "coordinator":HERE/"status.pseudo",
        "clock":HERE/"live_status.pseudo", "boundary":HERE/"kernel.S", "packager":HERE/"package.py",
        "support":ROOT/"authoring/public_publication_v1/source_support.py",
        "literals":ROOT/"authoring/jobs_audit_event/author_append.py",
        "buffer":ROOT/"authoring/jobs_audit_event/event.pseudo",
        "seed":ROOT/"native/directory_errno.hepta",
    }
    inputs={key:path.read_bytes() for key,path in paths.items()}
    support=load("durability_support",paths["support"],inputs["support"])
    owner=load("durability_owner",paths["coordinator_author"],inputs["coordinator_author"])
    literals=load("durability_literals",paths["literals"],inputs["literals"])
    reads=functions(inputs["buffer"],["read64","put"])
    pseudo="\n\n".join([
        inputs["policy"].decode(),
        *functions(inputs["coordinator"],["private_file","bad_fd","same_node","same_record"]),
        *functions(inputs["clock"],["clock_ns"]),
        reads[0].replace("def read64","def get"), reads[1],
        literals.literal("stdout_name",b"stdout.log\0"),
        literals.literal("stderr_name",b"stderr.log\0"),
    ])
    constants=owner.shared_constants(support)
    support.require(constants["D_ERR"]+144<=constants["RAW"]-24,"Durability state overlaps record frame")
    program,_,proof=support.compile_new(support.tools(hepta),inputs["seed"],{},pseudo,constants,
                                        "runtime_stream_final_durability")
    support.require(all(path.read_bytes()==inputs[key] for key,path in paths.items()),
                    "Durability author inputs changed")
    output.mkdir(mode=0o700)
    (output/"stream_final_durability.hepta").write_bytes(program)
    (output/"AUTHOR.json").write_bytes(support.ENCODE({
        "schema":"hepta.runtime.stream-final-durability.author.v1",**proof,
        "source_inputs":{str(paths[key].relative_to(ROOT)):support.identity(raw) for key,raw in inputs.items()},
        "shared_workspace_bytes":constants["WORK"],"private_terminal_barrier":True,
        "public_activation":False,
    }))
    print(json.dumps({key:proof[key] for key in ("source","functions","blocks","operations")},sort_keys=True))

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--hepta",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    derive(a.hepta,a.output)
