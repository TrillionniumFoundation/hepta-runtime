#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Explicit generic Core v9 word64-to-v8 semantic source projection.

Build-time author only; this does not qualify a native v9 workspace frontend.
All original functions and recursion remain. Every word operation maps to one
typed helper call. Helpers check the entire eight-byte extent before access.
"""
from __future__ import annotations
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import sys

WORD_OPS = {f"buffer.{mode}.u64.{order}": (mode,order)
            for mode in ("load","store") for order in ("le","be")}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def pin(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()


def param(name,typ):
    return {"name":name,"type":typ}


def instruction(op,args=(),out=(),**attrs):
    return {"op":op,"args":list(args),"out":[param(*value) for value in out],"attrs":attrs}


def const(name,typ,value):
    return instruction("const",out=[(name,typ)],value=value)


def block(name,params,ops,term):
    return {"id":name,"params":deepcopy(params),"ops":ops,"term":term}


def branch(cond,yes,no,args):
    return {"op":"branch","cond":cond,"then":{"target":yes,"args":list(args)},
            "else":{"target":no,"args":list(args)}}


def returns(*values):
    return {"op":"ret","values":list(values)}


def helper(name,operation,buffer_type):
    mode,order=WORD_OPS[operation]
    require(buffer_type in ("readbuf","mutbuf") and (mode=="load" or buffer_type=="mutbuf"),
            "word helper loan type differs")
    types=[buffer_type,"usize"]+(["u64"] if mode=="store" else [])
    args=[param("v"+str(i),typ) for i,typ in enumerate(types)]
    base=[p["name"] for p in args]
    entry=block("b0",args,[
        instruction("buffer.len",["v0"],[("extent","usize")]),
        instruction("compare.le",["v1","extent"],[("offset_ok","bool")]),
    ],branch("offset_ok","b1","b3",[*base,"extent"]))
    check_params=[param("g"+str(i),typ) for i,typ in enumerate([*types,"usize"])]
    check_names=[p["name"] for p in check_params]
    check=block("b1",check_params,[
        instruction("int.sub.wrap",[check_names[-1],"g1"],[("remaining","usize")]),
        const("eight","usize",8),
        instruction("compare.ge",["remaining","eight"],[("whole_word","bool")]),
    ],branch("whole_word","b2","b3",check_names))
    access_params=[param("h"+str(i),typ) for i,typ in enumerate([*types,"usize"])]
    ops=[]
    if mode=="load":
        ops.append(const("acc0","u64",0))
    for index in range(8):
        ops.extend([const("delta"+str(index),"usize",index),
                    instruction("int.add.wrap",["h1","delta"+str(index)],[("at"+str(index),"usize")])])
        shift=index*8 if order=="le" else (7-index)*8
        if mode=="load":
            ops.extend([
                instruction("buffer.load",["h0","at"+str(index)],[("byte"+str(index),"u8")]),
                instruction("int.cast",["byte"+str(index)],[("wide"+str(index),"u64")],mode="wrap"),
                const("shift"+str(index),"u64",shift),
                instruction("int.shl.checked",["wide"+str(index),"shift"+str(index)],[("part"+str(index),"u64")]),
                instruction("bit.or",["acc"+str(index),"part"+str(index)],[("acc"+str(index+1),"u64")]),
            ])
        else:
            ops.extend([
                const("shift"+str(index),"u64",shift),
                instruction("int.shr.checked",["h2","shift"+str(index)],[("part"+str(index),"u64")]),
                instruction("int.cast",["part"+str(index)],[("byte"+str(index),"u8")],mode="wrap"),
                instruction("buffer.store",["h0","at"+str(index),"byte"+str(index)]),
            ])
    if mode=="store":
        ops.append(const("success_zero","u64",0))
    access=block("b2",access_params,ops,returns("acc8") if mode=="load" else returns("success_zero"))
    fail_params=[param("z"+str(i),typ) for i,typ in enumerate([*types,"usize"])]
    # Exactly the extent always raises the existing bounds trap without writing
    # a target byte, including an empty extent or the maximum usize extent.
    if mode=="load":
        failure_ops=[instruction("buffer.load",["z0",fail_params[-1]["name"]],[("unreachable_byte","u8")]),
                     const("unreachable_zero","u64",0)]
        failure_return=returns("unreachable_zero")
    else:
        failure_ops=[const("unreachable_byte","u8",0),
                     instruction("buffer.store",["z0",fail_params[-1]["name"],"unreachable_byte"]),
                     const("unreachable_zero","u64",0)]
        failure_return=returns("unreachable_zero")
    failure=block("b3",fail_params,failure_ops,failure_return)
    return {"name":name,"params":args,"returns":["u64"],
            "effects":["read" if mode=="load" else "write","trap"],
            "entry":"b0","blocks":[entry,check,access,failure]}


def types_by_name(fn):
    result={}
    rows=[*fn["params"],*[v for b in fn["blocks"] for v in b["params"]],
          *[v for b in fn["blocks"] for op in b["ops"] for v in op["out"]]]
    for row in rows:
        require(row["name"] not in result or result[row["name"]]==row["type"],
                "inconsistent verified SSA type")
        result[row["name"]]=row["type"]
    return result


def recursive_sccs(document):
    graph={fn["name"]:{op["attrs"]["function"] for b in fn["blocks"] for op in b["ops"]
                       if op["op"]=="call"} for fn in document["functions"]}
    count=0
    index,low,stack,active,components={},{},[],set(),[]
    def visit(v):
        nonlocal count
        index[v]=low[v]=count;count+=1
        stack.append(v);active.add(v)
        for w in sorted(graph[v]):
            if w not in graph:
                continue
            if w not in index:
                visit(w);low[v]=min(low[v],low[w])
            elif w in active:
                low[v]=min(low[v],index[w])
        if low[v]==index[v]:
            component=[]
            while True:
                w=stack.pop();active.remove(w);component.append(w)
                if w==v:break
            if len(component)>1 or v in graph[v]:
                components.append(sorted(component))
    for name in graph:
        if name not in index:visit(name)
    return sorted(components)


def shape(document):
    return {"functions":len(document["functions"]),
            "blocks":sum(len(fn["blocks"]) for fn in document["functions"]),
            "operations":sum(len(b["ops"]) for fn in document["functions"] for b in fn["blocks"])}


def project(checked):
    from hepta.hia_program import verify_program
    original=checked.as_dict()
    require(original["schema"]=="hepta.hia.program.v9","projection requires explicit Core v9")
    result=deepcopy(original)
    result["schema"]="hepta.hia.program.v8"
    names={fn["name"] for fn in result["functions"]}
    number=max([int(n[1:]) for n in names if re.fullmatch(r"f[0-9]+",n)]+[-1])+1
    helpers,helper_rows,mapping={},{},[]
    for fn in result["functions"]:
        types=types_by_name(fn)
        used_names=set(types);temporary=0
        for b in fn["blocks"]:
            for ordinal,op in enumerate(b["ops"]):
                if op["op"] not in WORD_OPS:
                    continue
                require(op["attrs"]=={},"verified word instruction has unexpected attributes")
                key=(op["op"],types[op["args"][0]])
                if key not in helpers:
                    while "f"+str(number) in names:
                        number+=1
                    name="f"+str(number);number+=1;names.add(name)
                    helpers[key]=helper(name,*key)
                    helper_rows[name]={"operation":key[0],"buffer_type":key[1]}
                target=helpers[key]["name"]
                call_out=deepcopy(op["out"])
                if WORD_OPS[op["op"]][0]=="store":
                    while "word64_unused_"+str(temporary) in used_names:
                        temporary+=1
                    name="word64_unused_"+str(temporary);temporary+=1;used_names.add(name)
                    call_out=[param(name,"u64")]
                replacement={"op":"call","args":deepcopy(op["args"]),"out":call_out,
                             "attrs":{"function":target}}
                mapping.append({"function":fn["name"],"block":b["id"],"op_index":ordinal,
                                "original":deepcopy(op),"projected":deepcopy(replacement)})
                b["ops"][ordinal]=replacement
    result["functions"].extend(helpers.values())
    projected=verify_program(result)
    inverse=deepcopy(projected.as_dict())
    inverse["functions"]=[fn for fn in inverse["functions"] if fn["name"] not in helper_rows]
    inverse["schema"]="hepta.hia.program.v9"
    functions={fn["name"]:fn for fn in inverse["functions"]}
    for row in mapping:
        b=next(b for b in functions[row["function"]]["blocks"] if b["id"]==row["block"])
        require(b["ops"][row["op_index"]]==row["projected"],"projection mapping is not exact")
        b["ops"][row["op_index"]]=deepcopy(row["original"])
    require(inverse==original,"complete source inverse differs")
    before,after=recursive_sccs(original),recursive_sccs(projected.as_dict())
    require(before==after,"original recursion SCCs changed")
    proof={
        "schema":"hepta.runtime.core-word64-semantic-projection.v1",
        "status":"VERIFIED_SOURCE_PROJECTION",
        "original_schema":original["schema"],"projected_schema":result["schema"],
        "original_function_count":len(original["functions"]),
        "projected_function_count":len(result["functions"]),
        "original_shape":shape(original),"projected_shape":shape(projected.as_dict()),
        "all_original_functions_preserved":True,
        "complete_document_inverse_exact":True,"recursive_sccs":before,
        "helper_functions":helper_rows,"operation_mapping":mapping,
        "original_canonical_document":pin(canonical(original)),
        "projected_canonical_document":pin(canonical(projected.as_dict())),
        "semantic_contract":{
            "whole_eight_byte_check_before_access":True,
            "overflow_safe_relative_extent_check":True,
            "little_and_big_endian_explicit":True,
            "original_loan_arguments_and_loan_types_preserved":True,
            "no_additional_owner_or_borrow_operations":True,
            "original_caller_visible_trap_prefix_preserved":True,
            "execution_fuel_cost_preserved":False},
        "actual_lowered_module_budgets_must_be_checked_by_consumer":True,
        "native_semantic_projection_qualified":False,
        "original_v9_workspace_frontend_qualified":False,
        "cold_qualified":False,"public_route_qualified":False}
    return projected,proof


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta",type=Path,required=True)
    parser.add_argument("--source",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    require(not sys.flags.optimize,"projection assertions require a nonoptimized process")
    sys.path.insert(0,str(args.hepta.resolve(strict=True)))
    from hepta.hia_agent_assembly import assemble_program,render_assembly
    source=args.source.resolve(strict=True).read_bytes()
    original=assemble_program(source)
    candidate,proof=project(original)
    output=args.output.resolve()
    output.mkdir(mode=0o700,parents=True,exist_ok=False)
    rendered=render_assembly(candidate).encode()
    require(args.source.resolve(strict=True).read_bytes()==source,"source changed during projection")
    (output/"original.hepta").write_bytes(source)
    (output/"projected.hepta").write_bytes(rendered)
    proof.update(original_source=pin(source),projected_source=pin(rendered),
                 source_author=pin(Path(__file__).read_bytes()),
                 original_source_path=str(args.source.resolve(strict=True)))
    (output/"PROJECTION.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:proof[k] for k in ("status","original_function_count","projected_function_count",
        "recursive_sccs","original_source","projected_source","projected_shape")},sort_keys=True))


if __name__=="__main__":
    main()
