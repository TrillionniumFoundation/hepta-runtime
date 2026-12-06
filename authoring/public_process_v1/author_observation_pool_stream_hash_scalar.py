#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author a streaming wrapper around the original exact SHA256 round graph."""
from __future__ import annotations
import argparse
import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import stat
from types import ModuleType
HERE=Path(__file__).resolve().parent
SUPPORT="authoring/public_publication_v1/source_support.py"
PROFILE="src/mcp/runtime/ssh_observation_profile.rs"
SHA_SOURCE="examples/hia_bootstrap/sha256.hepta"
PINS={SUPPORT:(10613,"2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"),
      PROFILE:(25193,"5ed536fbbc748b4f76095fb17614a053d25070bdd6f32ea728e03cad851f7b82")}
SHA_PIN=(24442,"93e97ac37f91fea4e0fa927f1af3b197bff31fb5f8edd2bfd4e70566fdc23c80")

def require(value,message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())


def nine(v):
    return [v.st_dev,v.st_ino,v.st_mode,v.st_nlink,v.st_uid,v.st_gid,v.st_size,v.st_mtime_ns,v.st_ctime_ns]


def capture(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        before=os.fstat(fd)
        require(stat.S_ISREG(before.st_mode),"Non-regular input: "+str(path))
        pieces=[]
        while True:
            block=os.read(fd,1048576)
            if not block:
                break
            pieces.append(block)
        raw=b"".join(pieces)
        require(nine(os.fstat(fd))==nine(before)==nine(os.lstat(path)),"Input identity changed: "+str(path))
        require(len(raw)==before.st_size,"Input extent changed: "+str(path))
        return raw,nine(before)
    finally:
        os.close(fd)


def fixed_eight_byte_helper(original,name):
    """Expand the original eight iterations, preserving every byte operation.

    The original complete SHA source is pinned above. Its helper has no
    variable loop bound: the private induction value starts at zero, compares
    with eight, and increments by one. All original scalar and byte-access
    operations are copied in the same order, including wrap/cast/checked
    shifts and each individual bounds-checked read/write. Only the known
    branches and jumps disappear; no wider memory operation is introduced.
    """
    require(original["name"] in ("f3","f4") and name in ("f7","f8"),"Fixed helper domain differs")
    require([b["id"] for b in original["blocks"]]==["b0","b1","b2","b3"],"Original helper block domain differs")
    blocks={b["id"]:b for b in original["blocks"]}
    require(blocks["b0"]["term"]["op"]=="jump" and blocks["b0"]["term"]["target"]=="b1",
            "Original helper initialization differs")
    require(blocks["b1"]["term"]["op"]=="branch" and blocks["b1"]["term"]["then"]["target"]=="b2"
            and blocks["b1"]["term"]["else"]["target"]=="b3","Original helper loop branch differs")
    require(blocks["b2"]["term"]["op"]=="jump" and blocks["b2"]["term"]["target"]=="b1"
            and blocks["b3"]["term"]["op"]=="ret","Original helper exit differs")
    params=copy.deepcopy(original["params"])
    mapping={p["name"]:p["name"] for p in params}
    operations=[];trace=[];next_value=len(params)
    def expand(block,arguments,iteration):
        nonlocal next_value
        require(len(arguments)==len(block["params"]),"Copied block argument shape differs")
        for p,v in zip(block["params"],arguments,strict=True):mapping[p["name"]]=v
        start=len(operations);copied=[]
        for op in block["ops"]:
            new=copy.deepcopy(op);new["args"]=[mapping[x] for x in op["args"]]
            for before,after in zip(op["out"],new["out"],strict=True):
                value="v"+str(next_value);next_value+=1
                mapping[before["name"]]=value;after["name"]=value
            operations.append(new);copied.append(new)
        trace.append(dict(block=block["id"],iteration=iteration,first_operation=start,
            operation_count=len(copied),original_operations=copy.deepcopy(block["ops"]),
            copied_operations=copy.deepcopy(copied),value_mapping=dict(mapping)))
    expand(blocks["b0"],[p["name"] for p in params],0)
    current=[mapping[x] for x in blocks["b0"]["term"]["args"]]
    for iteration in range(8):
        expand(blocks["b1"],current,iteration)
        current=[mapping[x] for x in blocks["b1"]["term"]["then"]["args"]]
        expand(blocks["b2"],current,iteration)
        current=[mapping[x] for x in blocks["b2"]["term"]["args"]]
    expand(blocks["b1"],current,8)
    current=[mapping[x] for x in blocks["b1"]["term"]["else"]["args"]]
    expand(blocks["b3"],current,8)
    result=copy.deepcopy(original);result["name"]=name;result["entry"]="b0"
    result["blocks"]=[dict(id="b0",params=copy.deepcopy(params),ops=operations,
        term=dict(op="ret",values=[mapping[x] for x in blocks["b3"]["term"]["values"]]))]
    return result,dict(original_complete_function=copy.deepcopy(original),
        fixed_iteration_domain=list(range(8)),exit_induction_value=8,expanded_blocks=trace,
        original_byte_access_order_preserved=True,no_word_opcode_or_schema_upgrade=True,
        complete_expanded_function=copy.deepcopy(result))


def scalar_helper_simplification(function):
    """Only prove constants and discard unused, proven nontrapping scalars.

    Every original buffer.load/store remains in original order. No memory
    operation, view, bound, width, byte order or opcode profile is replaced.
    The full instruction-indexed inverse is recorded, including discarded
    constants and induction values from the exact eight-iteration expansion.
    """
    require(len(function["blocks"])==1,"Expanded helper must be one block")
    original=copy.deepcopy(function);block=original["blocks"][0]
    require(block["term"]["op"]=="ret","Expanded helper return differs")
    known={};folded=[];folds=[]
    for index,operation in enumerate(block["ops"]):
        op=copy.deepcopy(operation);name=op["op"];value=None
        if name=="const":
            require(len(op["out"])==1,"Scalar constant result differs")
            known[op["out"][0]["name"]]=op["attrs"]["value"]
        elif len(op["out"])==1 and all(v in known for v in op["args"]):
            values=[known[v] for v in op["args"]]
            typ=op["out"][0]["type"]
            if typ in ("u64","usize") and name in ("int.add.wrap","int.sub.wrap","int.mul.wrap"):
                a,b=values
                value={"int.add.wrap":lambda:a+b,"int.sub.wrap":lambda:a-b,"int.mul.wrap":lambda:a*b}[name]()&((1<<64)-1)
            elif name=="int.cast" and op["attrs"]=={"mode":"wrap"} and typ in ("u8","u64","usize"):
                value=values[0]&((1<<(8 if typ=="u8" else 64))-1)
            elif typ=="u64" and name in ("int.shl.checked","int.shr.checked") and 0<=values[1]<64:
                value=((values[0]<<values[1]) if name=="int.shl.checked" else (values[0]>>values[1]))&((1<<64)-1)
            elif typ=="u64" and name in ("bit.and","bit.or","bit.xor"):
                a,b=values;value={"bit.and":lambda:a&b,"bit.or":lambda:a|b,"bit.xor":lambda:a^b}[name]()
            elif name=="compare.lt" and typ=="bool":value=values[0]<values[1]
            if value is not None:
                op=dict(op="const",args=[],attrs=dict(value=value),out=copy.deepcopy(operation["out"]))
                known[op["out"][0]["name"]]=value
                folds.append(dict(index=index,before=copy.deepcopy(operation),after=copy.deepcopy(op),arguments=values))
        folded.append(op)
    def nontrapping(op):
        if op["op"] in ("const","int.add.wrap","int.sub.wrap","int.mul.wrap","bit.and","bit.or","bit.xor","compare.lt"):
            return True
        if op["op"]=="int.cast":return op["attrs"]=={"mode":"wrap"}
        if op["op"] in ("int.shl.checked","int.shr.checked"):
            return len(op["args"])==2 and op["args"][1] in known and 0<=known[op["args"][1]]<64
        return False
    live=set(block["term"]["values"]);kept=[];discarded=[]
    for index in reversed(range(len(folded))):
        op=folded[index];outputs={v["name"] for v in op["out"]}
        if not outputs&live and nontrapping(op):
            discarded.append(dict(index=index,operation=copy.deepcopy(op)))
        else:
            live-=outputs;live.update(op["args"]);kept.append((index,op))
    kept.reverse();discarded.reverse()
    result=copy.deepcopy(original);result["blocks"][0]["ops"]=[op for _,op in kept]
    memory=lambda ops:[op for op in ops if op["op"] in ("buffer.load","buffer.store")]
    require(memory(block["ops"])==memory(result["blocks"][0]["ops"]),"Complete ordered byte operations changed")
    reconstructed={index:copy.deepcopy(op) for index,op in kept}
    for row in discarded:
        require(row["index"] not in reconstructed,"Duplicate removed index")
        reconstructed[row["index"]]=copy.deepcopy(row["operation"])
    require(sorted(reconstructed)==list(range(len(folded))),"Complete helper inverse population differs")
    for row in folds:
        require(reconstructed[row["index"]]==row["after"],"Folded scalar inverse differs")
        reconstructed[row["index"]]=copy.deepcopy(row["before"])
    inverse=copy.deepcopy(result);inverse["blocks"][0]["ops"]=[reconstructed[i] for i in range(len(folded))]
    require(inverse==original,"Complete expanded helper inverse differs")
    return result,dict(original_complete_function=original,constant_folds=folds,
        removed_proven_nontrapping_scalars=discarded,kept_original_indices=[i for i,_ in kept],
        complete_inverse_exact=True,all_byte_operations_exact_and_in_order=True,
        complete_after_function=copy.deepcopy(result))


def inline_original_rotate(compression,rotate):
    """Inline the entire pinned seven-operation rotate without algebra changes."""
    require(rotate["name"]=="f2" and len(rotate["blocks"])==1,"Original rotate domain differs")
    body=rotate["blocks"][0]
    require(len(body["ops"])==7 and body["term"]==dict(op="ret",values=["v8"]),"Original complete rotate body differs")
    require([op["op"] for op in body["ops"]]==[
        "int.shr.checked","const","int.sub.wrap","int.shl.checked","const","bit.and","bit.or"],
        "Original rotate instruction order differs")
    result=copy.deepcopy(compression);used=[]
    for b in result["blocks"]:
        used.extend(p["name"] for p in b["params"])
        used.extend(p["name"] for op in b["ops"] for p in op["out"])
    next_value=max(int(v[1:]) for v in used)+1;relations=[]
    for block in result["blocks"]:
        expanded=[];changes=[]
        for position,op in enumerate(block["ops"]):
            if op["op"]!="call" or op["attrs"]!={"function":"f2"}:
                expanded.append(copy.deepcopy(op));continue
            require(len(op["args"])==2 and len(op["out"])==1 and op["out"][0]["type"]=="u64","Original rotate call signature differs")
            mapping={p["name"]:v for p,v in zip(rotate["params"],op["args"],strict=True)}
            copied=[]
            for operation in body["ops"]:
                new=copy.deepcopy(operation);new["args"]=[mapping[v] for v in operation["args"]]
                for old,new_out in zip(operation["out"],new["out"],strict=True):
                    if old["name"]=="v8":value=op["out"][0]["name"]
                    else:value="v"+str(next_value);next_value+=1
                    mapping[old["name"]]=value;new_out["name"]=value
                copied.append(new)
            changes.append(dict(original_position=position,expanded_position=len(expanded),before=copy.deepcopy(op),after=copy.deepcopy(copied)))
            expanded.extend(copied)
        block["ops"]=expanded
        relations.append(dict(block=block["id"],calls=changes))
    inverse=copy.deepcopy(result)
    for row in relations:
        block=next(b for b in inverse["blocks"] if b["id"]==row["block"])
        for call in reversed(row["calls"]):
            at=call["expanded_position"];count=len(call["after"])
            require(block["ops"][at:at+count]==call["after"],"Complete inline rotate span differs")
            block["ops"][at:at+count]=[copy.deepcopy(call["before"])]
    require(inverse==compression,"Complete original compression inverse differs")
    require(sum(len(r["calls"]) for r in relations)==10,"Original rotate call-site population differs")
    return result,dict(original_complete_rotate=copy.deepcopy(rotate),inline_sites=relations,
        complete_compression_inverse_exact=True,all_original_rotate_operations_preserved=True)


def derive_round_graph(api,raw):
    assemble,render=api[3:]
    original=assemble(raw).as_dict()
    require([f["name"] for f in original["functions"]]==["f0","f1","f2","f3","f4"],
            "Original complete SHA function domain changed")
    f0=original["functions"][0]
    blocks={b["id"]:b for b in f0["blocks"]}
    initializer=copy.deepcopy(blocks["b6"])
    stop=next(i for i,op in enumerate(initializer["ops"]) if op["op"]=="buffer.len")
    literals=initializer["ops"][:stop]
    require(len(literals)==216 and literals[-1]["out"]==[dict(name="v254",type="u64")],
            "Original complete SHA initializer boundary changed")
    require(all(op["op"] in ("const","call") for op in literals),"Initializer contains nonliteral operations")
    require([op["attrs"].get("function") for op in literals if op["op"]=="call"]==["f4"]*72,
            "Original SHA constants/state writes changed")
    init=dict(name="f6",params=copy.deepcopy(initializer["params"]),returns=["u64"],
              effects=["read","write","trap"],entry="b0",blocks=[dict(id="b0",
              params=copy.deepcopy(initializer["params"]),ops=literals,term=dict(op="ret",values=["v254"]))])
    chosen=[copy.deepcopy(blocks["b"+str(i)]) for i in range(16,22)]
    require(chosen[-1]["term"]==dict(op="jump",target="b7",args=["v455","v456","v457","v458","v556"]),
            "Original compression exit changed")
    old_exit=copy.deepcopy(chosen[-1]["term"])
    chosen[-1]["term"]=dict(op="ret",values=["v556"])
    params=[dict(name="v0",type="readbuf"),dict(name="v1",type="mutbuf"),dict(name="v2",type="mutbuf")]
    front=dict(id="b0",params=copy.deepcopy(params),ops=[
        dict(op="const",args=[],attrs=dict(value=0),out=[dict(name="v10000",type="u64")]),
        dict(op="const",args=[],attrs=dict(value=16),out=[dict(name="v10001",type="u64")])],
        term=dict(op="jump",target="b16",args=["v0","v1","v2","v10000","v10000","v10001"]))
    compression=dict(name="f5",params=params,returns=["u64"],effects=["read","write","trap"],
                     entry="b0",blocks=[front,*chosen])
    inverse=copy.deepcopy(chosen);inverse[-1]["term"]=old_exit
    require(inverse==[blocks["b"+str(i)] for i in range(16,22)],"Whole compression graph inverse differs")
    read8,read_relation=fixed_eight_byte_helper(original["functions"][3],"f7")
    write8,write_relation=fixed_eight_byte_helper(original["functions"][4],"f8")
    original_compression=copy.deepcopy(compression);original_init=copy.deepcopy(init)
    redirected=[]
    for function in (compression,init):
        for block in function["blocks"]:
            for index,op in enumerate(block["ops"]):
                if op["op"]=="call" and op["attrs"]["function"] in ("f3","f4"):
                    before=op["attrs"]["function"];after={"f3":"f7","f4":"f8"}[before]
                    redirected.append(dict(function=function["name"],block=block["id"],operation=index,before=before,after=after))
                    op["attrs"]["function"]=after
    restored=[copy.deepcopy(compression),copy.deepcopy(init)]
    by_name={f["name"]:f for f in restored}
    for row in redirected:
        block=next(b for b in by_name[row["function"]]["blocks"] if b["id"]==row["block"])
        op=block["ops"][row["operation"]]
        require(op["attrs"]["function"]==row["after"],"Exact helper redirect inverse differs")
        op["attrs"]["function"]=row["before"]
    require(restored==[original_compression,original_init],"Complete original SHA compression/initializer inverse differs")
    compression,rotate_inline_relation=inline_original_rotate(compression,original["functions"][2])
    read8,read_scalar_relation=scalar_helper_simplification(read8)
    write8,write_scalar_relation=scalar_helper_simplification(write8)
    seed=copy.deepcopy(original);seed["functions"].extend((compression,init,read8,write8))
    require(render(dict(original,functions=seed["functions"][:5])).encode()==raw,
            "Original complete SHA prefix inverse differs")
    proof=dict(original=pin(raw),whole_original_program_prefix_exact=True,
        compression_blocks=["b"+str(i) for i in range(16,22)],compression_all_operations_except_explicit_helper_targets_exact=True,
        compression_original_exit=old_exit,compression_new_exit=chosen[-1]["term"],
        complete_compression_graph_inverse_exact=True,initializer_original_block="b6",
        initializer_complete_operation_prefix=stop,initializer_all_operations_except_explicit_helper_targets_exact=True,
        fixed_eight_byte_read_relation=read_relation,fixed_eight_byte_write_relation=write_relation,
        complete_helper_redirects=redirected,complete_original_compression_initializer_inverse_exact=True,
        rotate_inline_relation=rotate_inline_relation,read_scalar_relation=read_scalar_relation,
        write_scalar_relation=write_scalar_relation,complete_original_ir_inverse_exact=True,
        original_padding_and_whole_input_limit_not_used_as_streaming_authority=True)
    return render(seed).encode(),proof


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args();runtime=args.runtime.resolve(strict=True);hepta=args.hepta.resolve(strict=True)
    output=args.output.absolute();require(not output.exists(),"Output already exists")
    paths={k:runtime/k for k in PINS};paths[SHA_SOURCE]=hepta/SHA_SOURCE
    pseudo=HERE/"observation_pool_stream_hash_scalar.pseudo";author=Path(__file__).resolve(strict=True)
    all_paths=set(paths.values())|{pseudo,author};before={p:capture(p) for p in all_paths}
    raw={k:before[p][0] for k,p in paths.items()}
    for name,expected in (PINS|{SHA_SOURCE:SHA_PIN}).items():
        require((len(raw[name]),hashlib.sha256(raw[name]).hexdigest())==expected,"Complete source differs: "+name)
    support=ModuleType("pool_stream_original_source_support");support.__file__=str(paths[SUPPORT])
    exec(compile(raw[SUPPORT],str(paths[SUPPORT]),"exec"),support.__dict__)
    api=support.tools(hepta);seed,relation=derive_round_graph(api,raw[SHA_SOURCE]);code=before[pseudo][0]
    require(all(isinstance(n,ast.FunctionDef) for n in ast.parse(code).body),"Pseudo contains non-function")
    result,names,proof=support.compile_new(api,seed,
        dict(compress="f5",initialize="f6",source_byte="f1",get="f7",put="f8",original_rotate="f2"),code.decode(),
        dict(REQUEST=support.WORD("HSHAQ001"),RESPONSE=support.WORD("HSHAR001"),STATE=support.WORD("HSHAW001"),
             INVALID=0xFFFFFFFF,SHORT=0xFFFFFFFE,ALIGN=(1<<64)-8),
        "runtime_public_process_observation_pool_stream_hash_scalar_v1")
    proof.update(schema="hepta.runtime.public-process.observation-pool-stream-hash-scalar-author.v1",aliases=names,
        canonical_sha_relation=relation,author=pin(before[author][0]),pseudo=pin(code),
        complete_references={k:pin(v) for k,v in raw.items()},original_read_chunk_bytes=16384,
        original_system_file_read_maximum_plus_one=16777217,maximum_retained_tail_bytes=64,
        native_executed=False,original_stream_tests_executed=False,pool_coordinator_connected=False,public_route_qualified=False)
    for path,expected in before.items():require(capture(path)==expected,"Complete input changed: "+str(path))
    output.mkdir();source=output/"public_process_observation_pool_stream_hash_scalar_v1.hepta"
    receipt=output/"public_process_observation_pool_stream_hash_scalar_v1_composition.json"
    source.write_bytes(result);receipt.write_bytes(support.ENCODE(proof));require(source.read_bytes()==result,"Readback differs")
    rows=[dict(path=str(p),**pin(before[p][0]),identity=before[p][1]) for p in sorted(all_paths,key=str)]
    after=[]
    for p in sorted(all_paths,key=str):
        body,identity=capture(p);after.append(dict(path=str(p),**pin(body),identity=identity))
    require(after==rows,"Final complete source bookend differs")
    report=dict(schema="hepta.runtime.public-process.pool-stream-hash-scalar-normal-product.v1",source=pin(result),
        source_path=str(source),composition=pin(receipt.read_bytes()),composition_path=str(receipt),
        original_inputs_before=rows,original_inputs_after=after,work_bytes=1280,output_bytes=64,
        request=["HSHAQ001","initialize0_update1_finish2","previous_total_bytes","chunk_bytes"],
        response=["HSHAR001","operation","total_bytes","tail_bytes","digest32_if_finish_else_zero"],
        original_chunk_bytes=16384,source_original_round_graph_inverse=True,native_executed=False,
        original_stream_tests_executed=False,pool_coordinator_connected=False,public_route_qualified=False)
    (output/"pool-stream-hash-scalar-normal-product.json").write_bytes(support.ENCODE(report))
    print(json.dumps(dict(output=str(output),component="observation_pool_stream_hash_scalar")))


if __name__=="__main__":
    main()


