# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Frozen 60 admitted + 40 refused + 4 wrapper cases; no randomized seeds."""
from dataclasses import dataclass
import json
from pathlib import Path
import contract as c

@dataclass(frozen=True)
class Case:
    name:str
    graph:bytes
    box:bytes
    output_length:int=512
    expected_status:int=512
    alias:str|None=None
    unaligned:bool=False

def cases():
    here=Path(__file__).resolve().parent
    spec=json.loads((here/"FIXTURES.json").read_bytes())
    authority=(here/"SYNTHETIC_AUTHORITY.json").read_bytes()
    if c.sha(authority)!=spec["source_manifest_sha256"]:
        raise ValueError("synthetic source manifest bytes differ")
    valid=spec["valid"]
    # This digest is deliberately standard canonical JSON shared with the source generator.
    serialized=json.dumps(valid,separators=(",",":"),ensure_ascii=False).encode()
    if c.sha(serialized)!=json.loads(authority)["ordered_valid_case_definitions_sha256"]:
        raise ValueError("fixed semantic case definitions differ")
    if (len(valid),len(spec["refusals"]),len(spec["wrapper_cases"]))!=(60,40,4):
        raise ValueError("fixed call family changed")
    rows=[]
    by_name={}
    for row in valid:
        edges=[(u,v,cost,int(source)) for u,v,cost,source in row["edges"]]
        case=Case(row["name"],c.make_graph(edges,spec["source_manifest_sha256"]),
            c.make_box(row["lower"],row["upper"],row["maximum"],row["mode"]))
        rows.append(case);by_name[case.name]=case
    for row in spec["refusals"]:
        seed=by_name[row["seed"]]
        graph,box=bytearray(seed.graph),bytearray(seed.box)
        output_length=512;m=row["mutation"];target=m["target"]
        if target=="output":
            output_length=m["resize"]
        else:
            buf=graph if target=="graph" else box
            if "resize" in m:
                buf[:]=buf[:m["resize"]]+b"\0"*max(0,m["resize"]-len(buf))
            elif "zero_range" in m:
                lo,hi=m["zero_range"];buf[lo:hi]=bytes(hi-lo)
            else:
                at=m["offset"];buf[at:at+8]=(int(m["value"])&c.MAX_U64).to_bytes(8,"little")
        rows.append(Case(row["name"],bytes(graph),bytes(box),output_length,row["expected_status"]))
    for row in spec["wrapper_cases"]:
        seed=by_name[row["seed"]]
        rows.append(Case(row["name"],seed.graph,seed.box,
            expected_status=int(row.get("expected_status",512)),
            alias=row.get("alias"),unaligned=row.get("unaligned",False)))
    if len(rows)!=c.NATIVE_CALLS or len({x.name for x in rows})!=len(rows):
        raise ValueError("unique fixed104 call count")
    return rows
