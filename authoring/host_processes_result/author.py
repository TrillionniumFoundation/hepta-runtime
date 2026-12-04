#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author the original process_rpc result pipeline over retained HIA owners."""
from __future__ import annotations
import argparse
import ast
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
PINS = {
    "native/extract_gateway.hepta": "0ef9fb3fb78e03f695ddad302adff0cdcf24d2cef3c2ad3df3a5ae294265eb49",
    "native/canonical_path.hepta": "1299634c825a52dafc3e3561aa673073cbdfaed877497fb848275768a6fa4f16",
    "native/serde_error.hepta": "14eea1ebc4bd12cb10e961d61bea58dded9befb15a3c67191fe6301577bc00e9",
    "native/serde_json.hepta": "ef9dd3a567acf523257c4245c022b8cefa9b3ddb83075e826f129b1a1f341d18",
    "authoring/public_read/result.pseudo": "e24309c33481fe39d48b826f21eee7efb9e94e3fe5c53e11abe030c16ab24bc6",
    "authoring/public_publication_v1/source_support.py": "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "src/mcp/runtime/operator.rs": "f9adf20f5cb6bdcfd15f993c1a548c5f35936fc060e0844a22742025b0afcaa3",
}
PREFIX = b"operator process request failed (do not blindly retry a signal): "
WORD = lambda value: int.from_bytes(value.encode(), "little")
CONSTANTS = dict(INVALID=0xFFFFFFFF, CAPACITY=0xFFFFFFFE, FIRST_ERROR=0xFFFF0000,
                 DELIVERY=0xFFFFFFCD, GROW=0xFFFFFFD0, MAXIMUM=(1 << 64)-1,
                 PREFIX_SIZE=len(PREFIX))
CONSTANTS.update({k: WORD(v) for k,v in dict(REQUEST="HPRRQ001", STATE="HPRGS001",
    ACTION="HPRGA001", MESSAGE="HRCFGM01", GROW_MAGIC="HGRWS002",
    DIAG_REQUEST="HSJERQ01", DIAG_RESULT="HSJERR01", VALUE_REQUEST="HSJVAL01",
    PRETTY_REQUEST="HPRPQ001").items()})
SHA = lambda raw: hashlib.sha256(raw).hexdigest()


def prefix_source():
    lines=["def process_prefix(o:mutbuf,at:u64) -> u64:"]
    end=len(PREFIX)//8*8
    for i in range(0,end,8):
        lines.append(f"    put(o,at+{i},{int.from_bytes(PREFIX[i:i+8], 'little')})")
    for i in range(end,len(PREFIX)):
        lines.append(f"    store(o,at+{i},{PREFIX[i]})")
    lines.append(f"    return at+{len(PREFIX)}")
    return "\n".join(lines)+"\n"


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","output"):
        p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args();root=a.runtime.resolve(strict=True)
    captured={root/name:(root/name).read_bytes() for name in PINS}
    captured.update({HERE/name:(HERE/name).read_bytes() for name in
                    ("continuation.pseudo","frame.pseudo","error.pseudo","pretty.pseudo","author.py")})
    for name,digest in PINS.items():
        if SHA(captured[root/name])!=digest:
            raise ValueError("preserved source differs: "+name)
    if PREFIX+b"{}" not in captured[root/"src/mcp/runtime/operator.rs"]:
        raise ValueError("original process error prefix differs")
    support_path=root/"authoring/public_publication_v1/source_support.py"
    spec=importlib.util.spec_from_file_location("host_processes_result_support",support_path)
    support=importlib.util.module_from_spec(spec)
    exec(compile(captured[support_path],str(support_path),"exec"),support.__dict__)
    api=support.tools(a.hepta.resolve(strict=True))
    original=captured[root/"native/extract_gateway.hepta"]
    renamed,renames=support.renamed(api,original,{"HEXWGA01":"HPRGA001"},"runtime_host_processes_result_import")
    restored,_=support.renamed(api,renamed,{"HPRGA001":"HEXWGA01"},api[3](original).as_dict()["module"])
    if restored!=original:
        raise ValueError("gateway namespace inverse differs")
    frame=captured[HERE/"frame.pseudo"].decode()
    continuation=captured[HERE/"continuation.pseudo"].decode()+"\n"+frame
    roots=dict(child="f16",finish="f17",region="f18",region_capacity="f19",reserve="f21",
        request_grow="f22",pending_grow="f23",admit_growth="f24",delivery_again="f25",
        load="f33",get="f34",put="f35")
    modules={}
    raw,names,proof=support.compile_new(api,renamed,roots,continuation,CONSTANTS,"runtime_host_processes_result")
    proof.update(retained_namespace_inverse_exact=True,private_magic_changes=renames,
                 original_gateway=support.identity(original),retained_child_growth_delivery_finish=True,
                 entry_replaced_for_exact_result_frame=True,
                 child_roles=["serde-error","serde-value","pretty-lexical","process-or-transport-error"],
                 fixed_local_children=[0,1,2,3],aliases=names)
    modules["host_processes_result"]=(raw,proof)
    path_source=captured[root/"native/canonical_path.hepta"]
    raw,names,proof=support.compile_new(api,path_source,dict(load="f18",put="f20"),
        captured[HERE/"pretty.pseudo"].decode(),CONSTANTS,"runtime_host_processes_result_pretty")
    proof.update(aliases=names,private_canonical_only=True,semantic_json_reparse=False,
        measure_before_output=True,original_two_space_indentation=True)
    modules["host_processes_result_pretty"]=(raw,proof)
    existing=captured[root/"authoring/public_read/result.pseudo"].decode()
    imported={n.name:ast.get_source_segment(existing,n) for n in ast.parse(existing).body
              if isinstance(n,ast.FunctionDef) and n.name in ("reason_literal","literal_size","literal")}
    if set(imported)!={"reason_literal","literal_size","literal"}:
        raise ValueError("original reason/literal function set differs")
    error=captured[HERE/"error.pseudo"].decode()+"\n"+frame+"\n"+prefix_source()+"\n"+"\n\n".join(imported.values())+"\n"
    raw,names,proof=support.compile_new(api,path_source,
        dict(load="f18",get="f19",put="f20",lossy_size="f13",lossy_copy="f14",errno_text="f23"),
        error,CONSTANTS,"runtime_host_processes_result_error")
    proof.update(aliases=names,retained_lossy_and_errno_inverse_exact=True,
        retained_reason_literal_source_sha256={name:SHA(text.encode()) for name,text in imported.items()},
        process_prefix_hex=PREFIX.hex(),unknown_reason_refused=True)
    modules["host_processes_result_error"]=(raw,proof)
    for path,raw in captured.items():
        if path.read_bytes()!=raw:raise ValueError("input changed during authoring: "+str(path))
    output=a.output.absolute();output.mkdir(parents=True,exist_ok=False)
    records={}
    for name,(raw,proof) in modules.items():
        proof.update(schema="hepta.runtime.host-processes-result.author.v1",owner=name,
            constants=CONSTANTS,inputs={str(p.relative_to(root)) if p.is_relative_to(root) else p.name:support.identity(v) for p,v in captured.items()},
            runtime_python_required=False,runtime_rust_required=False,public_registered=False,
            actual_native_qualified=False)
        (output/(name+".hepta")).write_bytes(raw)
        (output/(name+"_composition.json")).write_bytes(support.ENCODE(proof))
        records[name]={key:proof[key] for key in ("source","functions","blocks","operations")}
    for name in ("serde_error","serde_json"):
        (output/(name+".hepta")).write_bytes(captured[root/("native/"+name+".hepta")])
    (output/"author.json").write_bytes(support.ENCODE(records))
    print(json.dumps(records,sort_keys=True))

if __name__=="__main__":
    sys.dont_write_bytecode=True
    main()
