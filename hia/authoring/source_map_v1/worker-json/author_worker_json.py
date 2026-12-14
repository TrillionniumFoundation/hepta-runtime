#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author raw WorkerRequest JSON framing with the fixed original Hepta builder."""
import argparse, ast, copy, hashlib, json, sys
from pathlib import Path
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
REF=dict(bytes=36931,sha256="c7f577dcc3e2f0f0d08febe64a755cc91dcffb19debdcd1b08b3328a19933dcf")
REF_AUTHOR=dict(bytes=9110,sha256="2cc186bea1659d55129191e0546122125b14294accf48c3f18810719dfc2180d")
EXACT=["fail","whitespace","current","utf8_at","hex_read","string_point","utf8_width","utf8_write",
       "string_value","literal","number_token","digit_tail","unsigned_value","wrong_type","put",
       "typed_number_range","float_boundary_digit"]
FIELDS=["text","expected_analysis_sha256","collection","offset","limit","generated_position"]
def require(ok,message):
    if not ok:raise ValueError(message)
def dump(node):return ast.dump(node,include_attributes=False)
class Rename(ast.NodeTransformer):
    def __init__(self,mapping):self.mapping=mapping
    def visit_Name(self,node):
        node.id=self.mapping.get(node.id,node.id);return node
def specialize(original,scope,count):
    node=copy.deepcopy(original);node.name=scope+"_"+original.name.removeprefix("parse_")
    mapping={"key_field":scope+"_key","field_value":scope+"_field"}
    if scope=="position":mapping["SEEN_FIELDS"]="POSITION_SEEN"
    node=Rename(mapping).visit(node)
    before=ast.unparse(node)
    if original.name=="parse_object":
        needle="        if field != 0:\n"
        inserted="        if field == 0:\n            return fail(w, 25, word_load(w, CURSOR))\n"
        require(before.count(needle)==1,"unknown-field insertion location")
        after=before.replace(needle,inserted+needle)
        reversed_text=after.replace(inserted,"")
        change=dict(unknown_field_refusal_inserted=1,sequence_bounds_changed=0)
    else:
        require(before.count("field <= 10")==2,"sequence bounds")
        after=before.replace("field <= 10","field <= "+str(count))
        reversed_text=after.replace("field <= "+str(count),"field <= 10")
        change=dict(unknown_field_refusal_inserted=0,sequence_bounds_changed=2)
    reverse=Rename({v:k for k,v in mapping.items()}).visit(ast.parse(reversed_text).body[0]);reverse.name=original.name
    require(dump(reverse)==dump(original),"inverse struct-template AST differs")
    return ast.parse(after).body[0],dict(function=node.name,reference=original.name,fields=count,inverse_ast_exact=True,**change)
def matcher(name,fields,zero_based=False):
    lines=["def "+name+"(w:mutbuf) -> u64:"]
    for index,field in enumerate(fields):
        raw=field.encode();require(len(raw)<=24,"key capacity");padded=raw.ljust(24,b"\0")
        terms=["word_load(w, STRING_LENGTH) == "+str(len(raw))]
        for offset in range(0,len(raw),8):terms.append("word_load(w, KEY_BASE + "+str(offset)+") == "+str(int.from_bytes(padded[offset:offset+8],"little")))
        lines += ["    if "+" and ".join(terms)+":","        return "+str(index if zero_based else index+1)]
    return ast.parse("\n".join(lines+["    return "+("NONE" if zero_based else "0")])+"\n").body[0]
def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"use python3 -I -B")
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("hepta","output"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();a.hepta=a.hepta.resolve(strict=True);here=Path(__file__).resolve().parent
    depraw=(here/"HEPTA_INPUTS.json").read_bytes()
    require(PIN(depraw)["sha256"]=="5ec6682b6b389aad04270fd78b364470867c2b6159bcdad33754bad4d0db8160","fixed dependency manifest")
    deps=json.loads(depraw)
    require(deps["commit"]=="09b54a915d22d268cb8912600b91783923da9c87" and len(deps["files"])==50,"fixed dependency closure")
    captured={}
    for name,row in deps["files"].items():
        path=(a.hepta/name).resolve(strict=True);raw=path.read_bytes()
        require(path.is_relative_to(a.hepta) and PIN(raw)==row["identity"],"official input "+name);captured[path]=raw
    ref=(here/"admission_reference.pseudo").read_bytes();ref_author=(here/"admission_reference_author.py").read_bytes()
    require(PIN(ref)==REF and PIN(ref_author)==REF_AUTHOR,"reference source")
    originals={n.name:n for n in ast.parse(ref).body};pseudo=(here/"worker_json.pseudo").read_bytes();nodes=ast.parse(pseudo).body
    exact=[copy.deepcopy(originals[name]) for name in EXACT]
    require(all(dump(n)==dump(originals[n.name]) for n in exact),"unchanged helper ASTs")
    nodes.extend(exact)
    utf8=copy.deepcopy(originals["valid_utf8"])
    require(dump(utf8.body[0])==dump(ast.parse("at = 64").body[0]),"UTF-8 input origin")
    utf8.body[0].value.value=0;nodes.append(utf8);adaptations=[]
    for scope,count in (("worker",6),("position",2)):
        for form in ("object","sequence"):
            n,proof=specialize(originals["parse_"+form],scope,count);nodes.append(n);adaptations.append(proof)
    nodes += [matcher("worker_key",FIELDS),matcher("position_key",["line","column"]),matcher("collection_key",["summary","sources","names","mappings"],True)]
    state_node=next(n for n in ast.parse(ref_author).body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="STATE" for t in n.targets))
    constants={name:i*8 for i,name in enumerate(ast.literal_eval(state_node.value))}
    constants.update(NONE=(1<<64)-1,KEY_BASE=320,POOL_BASE=512,CLOSE_STRING=1114112,
        LITERAL_NULL=int.from_bytes(b"null","little"),LITERAL_TRUE=int.from_bytes(b"true","little"),
        LITERAL_FALSE=int.from_bytes(b"false","little"),REQUEST_MAGIC=int.from_bytes(b"HSRQ0001","little"))
    own=["TEXT_OFFSET","TEXT_LENGTH","EXPECTED_PRESENT","EXPECTED_OFFSET","EXPECTED_LENGTH","COLLECTION","OFFSET","LIMIT",
         "POSITION_PRESENT","POSITION_LINE","POSITION_COLUMN","POSITION_SEEN","STRUCT_KIND"]
    constants.update({name:360+i*8 for i,name in enumerate(own)})
    class Constants(ast.NodeTransformer):
        def visit_Name(self,n):
            return ast.copy_location(ast.Constant(constants[n.id]),n) if isinstance(n.ctx,ast.Load) and n.id in constants else n
    nodes=[Constants().visit(n) for n in nodes];ast.fix_missing_locations(ast.Module(body=nodes,type_ignores=[]))
    sys.path.insert(0,str(a.hepta))
    from tools.generate_hia_selfhost import Builder,compact_authoring_cfg,total_scalar_functions
    from hepta.hia_agent_assembly import assemble_program,render_assembly
    names={n.name:"f"+str(i) for i,n in enumerate(nodes)};require(len(names)==len(nodes),"duplicate function")
    signatures={n.name:([q.annotation.id for q in n.args.args],n.returns.id) for n in nodes};total=total_scalar_functions(nodes);functions=[]
    for n in nodes:
        b=Builder(n,names,signatures,total);b.statements(n.body)
        functions.append(dict(name=names[n.name],params=[b.param(q) for q in b.params],returns=[b.returns],effects=["read","write","trap"],entry="b0",blocks=b.blocks))
    doc=compact_authoring_cfg(dict(schema="hepta.hia.program.v9",module="source_map_worker_json_v1",functions=functions));raw=render_assembly(doc).encode()
    require(assemble_program(raw).as_dict()==doc,"checked assembly roundtrip")
    fs=doc["functions"];counts=dict(functions=len(fs),blocks=sum(len(f["blocks"]) for f in fs),operations=sum(len(b["ops"]) for f in fs for b in f["blocks"]))
    require(counts["functions"]<=128 and counts["blocks"]<=1536 and counts["operations"]<=8192,"original compiler module guard")
    require(all(len(f["blocks"])<=256 and all(len(b["params"])<=16 for b in f["blocks"]) for f in fs),"original compiler block guard")
    loaded={}
    for module in tuple(sys.modules.values()):
        filename=getattr(module,"__file__",None)
        if filename:
            path=Path(filename).resolve()
            if path.is_relative_to(a.hepta) and path.is_file():
                require(path in captured and path.read_bytes()==captured[path],"undeclared or changed Hepta input")
                loaded[str(path.relative_to(a.hepta))]=PIN(captured[path])
    for path,data in captured.items():require(path.read_bytes()==data,"terminal dependency drift")
    a.output.mkdir(parents=True,exist_ok=False);composed=(ast.unparse(ast.Module(body=nodes,type_ignores=[]))+"\n").encode()
    report=dict(schema="hepta.runtime.source-map-worker-json.author.v1",source=PIN(raw),pseudo=PIN(pseudo),author=PIN(Path(__file__).read_bytes()),composed=PIN(composed),
        reference=REF,reference_author=REF_AUTHOR,unchanged_helpers=EXACT,unchanged_helper_asts_exact=True,
        utf8_input_origin_adaptation=dict(old=64,new=0),struct_template_adaptations=adaptations,aliases=names,constants=constants,
        official_hepta_inputs=loaded,hepta_commit=deps["commit"],**counts,input="raw WorkerRequest UTF-8 JSON",maximum_input_bytes=64<<20,
        workspace_formula="512 + input_bytes",output="HSRQ0001 mode 1",output_extent="128 + expected_utf8_bytes + text_utf8_bytes",
        all_errors_preserve_output=True,worker_request_typed_framing_only=True,source_map_semantic_validation_in_request_component=True,
        full_serde_diagnostic_prose=False,native_executed=False,public_route_registered=False,production_qualified=False,whole_runtime_replaced=False,old_stack_removal_qualified=False)
    (a.output/"source_map_worker_json_v1.hepta").write_bytes(raw);(a.output/"composed-worker-json.pseudo").write_bytes(composed)
    (a.output/"COMPOSITION.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps(dict(status="AUTHORED",source=PIN(raw),**counts),sort_keys=True))
if __name__=="__main__":main()
