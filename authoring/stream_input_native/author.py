#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author the private native input owner; Python is construction only."""
from pathlib import Path
from types import ModuleType
import argparse,ast,json
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
POLICIES=("owner","request","journal","write","render")
BROKER_SHA="449a7b71de89de207c06e90a61b81194a0f5141cd19b09691d05596d10b1d15a"
def load(name,path,raw):
    m=ModuleType(name);m.__file__=str(path)
    exec(compile(raw,str(path),"exec"),m.__dict__)
    return m
def funcs(raw):
    source=raw.decode()
    return {n.name:ast.get_source_segment(source,n) for n in ast.parse(source).body if isinstance(n,ast.FunctionDef)}
def derive(hepta,output,base64_mode):
    paths={"author":HERE/"author.py","layout":HERE/"layout.py",
        "broker":ROOT/"src/mcp/runtime/stream_broker.py",
        "support":ROOT/"authoring/public_publication_v1/source_support.py",
        "receiver_layout":ROOT/"authoring/stream_handoff_native/layout.py",
        "boundary":HERE/"kernel.fragment.S","integrator":HERE/"integrate.py","packager":HERE/"package.py",
        "json":ROOT/"authoring/stream_handoff_native/json.pseudo",
        "buffer":ROOT/"authoring/jobs_audit_event/event.pseudo",
        "seed":ROOT/"native/directory_errno.hepta",
        "base64":ROOT/"native/binary_codec.hepta",
        **{n:HERE/(n+".pseudo") for n in POLICIES}}
    inputs={k:p.read_bytes() for k,p in paths.items()}
    support=load("input_support",paths["support"],inputs["support"])
    layout=load("input_layout",paths["layout"],inputs["layout"])
    support.require(support.identity(inputs["broker"])["sha256"]==BROKER_SHA,"Original stream broker differs")
    support.require(base64_mode in (8,9),"Expected explicit deployment-bound strict base64 mode")
    helpers=funcs(inputs["json"]);buffer=funcs(inputs["buffer"])
    wanted=("value_end","field","field_count","number","literal_equal","quoted_end","bytes_equal",
            "append_text","decimal","hex_digit","hex_output")
    pseudo="\n\n".join([*(inputs[n].decode() for n in POLICIES),
        *(helpers[n] for n in wanted),buffer["read64"],buffer["read64"].replace("def read64","def get"),
        buffer["put"],layout.pool_source()])
    constants=layout.constants();constants["INPUT_BASE64_MODE"]=base64_mode
    program,names,proof=support.compile_new(support.tools(hepta),inputs["seed"],{},pseudo,constants,"runtime_stream_input_native")
    support.require(names["input_owner"]=="f0","Input owner is not native entry")
    support.require(all(p.read_bytes()==inputs[k] for k,p in paths.items()),"Author input changed")
    output.mkdir(mode=0o700)
    (output/"stream_input_native.hepta").write_bytes(program)
    report={"schema":"hepta.runtime.stream-input-native.author.v1",**proof,
        "source_inputs":{str(paths[k].relative_to(ROOT)):support.identity(v) for k,v in inputs.items()},
        "scope":"accepted_stream_input_only","public_activation":False,"whole_runtime_replaced":False,
        "base64_mode":base64_mode,"input_bound":65536,"write_deadline_seconds":5,
        "journal_before_pipe_write":True,"same_id_replay":False,"close_invalidates_fd_before_effect":True}
    (output/"AUTHOR.json").write_bytes(support.ENCODE(report))
    print(json.dumps(report,sort_keys=True))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--hepta",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    p.add_argument("--base64-mode",type=int,choices=(8,9),required=True)
    a=p.parse_args();derive(a.hepta,a.output,a.base64_mode)
