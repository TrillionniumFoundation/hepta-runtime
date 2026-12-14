#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compose unchanged HIA components with an explicit owned-buffer coordinator."""
import argparse, ast, copy, hashlib, json, sys
from pathlib import Path

PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
DEPENDENCIES_SHA="01d4c3461dd8faee29c0d470f5c8483d1741a6af43d70be39f6ba4a850d07d27"
COMMIT="09b54a915d22d268cb8912600b91783923da9c87"
def require(ok,message):
    if not ok:raise AssertionError(message)

def renamed(functions,mapping):
    out=copy.deepcopy(functions)
    def walk(value):
        if isinstance(value,list):
            for child in value:walk(child)
        elif isinstance(value,dict):
            if "function" in value:
                require(value["function"] in mapping,("unbound component call",value["function"]))
                value["function"]=mapping[value["function"]]
            for key,child in value.items():
                if key!="function":walk(child)
    for fn in out:fn["name"]=mapping[fn["name"]];walk(fn)
    return out

def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"use isolated -I -B")
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("hepta","components","output"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();here=Path(__file__).resolve().parent
    a.hepta=a.hepta.resolve(strict=True);a.components=a.components.resolve(strict=True);a.output=a.output.resolve()
    raw=(here/"HEPTA_INPUTS.json").read_bytes();require(PIN(raw)["sha256"]==DEPENDENCIES_SHA,"fixed Hepta manifest differs")
    dependencies=json.loads(raw);require(dependencies["commit"]==COMMIT and len(dependencies["files"])==51,"fixed Hepta scope differs")
    for name,record in dependencies["files"].items():
        path=(a.hepta/name).resolve(strict=True)
        require(path.is_relative_to(a.hepta) and PIN(path.read_bytes())==record["identity"],"official input differs: "+name)
    sys.path.insert(0,str(a.hepta));sys.path.insert(0,str(here))
    from hepta.hia_agent_assembly import assemble_program,render_assembly
    from tools.generate_hia_selfhost import Builder,compact_authoring_cfg,total_scalar_functions
    from resource_author import CONSTANTS,RESOURCE_NAMES,PARAMS
    from stage2_resources import resource_functions
    component_raw=a.components.read_bytes();components=json.loads(component_raw)
    require(len(components)==4 and {r["name"] for r in components}=={"request","report","content","query"},"four component identities required")
    loaded={}
    for record in components:
        path=(here/record["package_path"]).resolve(strict=True)
        require(path.is_relative_to(here),"component path escapes package")
        raw=path.read_bytes();require(PIN(raw)==record["source"],"component source differs: "+record["name"])
        loaded[record["name"]]=(raw,assemble_program(raw).as_dict(),path)
    pseudo=(here/"stage2.pseudo").read_bytes()
    class Constants(ast.NodeTransformer):
        def visit_Name(self,node):
            if isinstance(node.ctx,ast.Load) and node.id in CONSTANTS:return ast.copy_location(ast.Constant(CONSTANTS[node.id]),node)
            return node
    nodes=Constants().visit(ast.parse(pseudo)).body
    names={name:"f"+str(i) for i,name in enumerate(RESOURCE_NAMES)}
    signatures={name:([t for _,t in PARAMS[name]],"u32") for name in RESOURCE_NAMES}
    for node in nodes:
        require(isinstance(node,ast.FunctionDef) and node.name not in names,"non-function or duplicate helper")
        names[node.name]="f"+str(len(names))
        signatures[node.name]=([arg.annotation.id for arg in node.args.args],node.returns.id)
    imported=[];proofs=[];cursor=len(RESOURCE_NAMES)+len(nodes)
    for record in components:
        raw,document,path=loaded[record["name"]];old=document["functions"]
        mapping={fn["name"]:"f"+str(cursor+i) for i,fn in enumerate(old)};cursor+=len(old)
        changed=renamed(old,mapping)
        require(renamed(changed,{v:k for k,v in mapping.items()})==old,"component reverse equality failed")
        entry=old[0]
        signatures["component_"+record["name"]]=([x["type"] for x in entry["params"]],entry["returns"][0])
        names["component_"+record["name"]]=mapping[entry["name"]]
        for alias,original in record.get("exports",{}).items():
            selected=next(fn for fn in old if fn["name"]==original)
            require("component_"+alias not in names,"duplicate imported helper alias")
            signatures["component_"+alias]=([x["type"] for x in selected["params"]],selected["returns"][0])
            names["component_"+alias]=mapping[original]
        imported.extend(changed)
        proofs.append(dict(name=record["name"],source=record["source"],function_mapping=mapping,
            reverse_full_function_equality=True,original_schema=document["schema"],original_module=document["module"]))
    class WordBuilder(Builder):
        def expr(self,node):
            if isinstance(node,ast.Call) and isinstance(node.func,ast.Name):
                if node.func.id=="word_store":
                    v=[self.expr(x) for x in node.args]
                    return self.op("buffer.store.u64.le",[v[0],self.cast(v[1],"usize"),self.cast(v[2],"u64")])
                if node.func.id=="copy_range":
                    v=[self.expr(x) for x in node.args]
                    return self.op("buffer.copy_range",[v[1],v[0],self.cast(v[3],"usize"),self.cast(v[2],"usize"),self.cast(v[4],"usize")])
                if node.func.id=="clear_prefix":
                    v=[self.expr(x) for x in node.args]
                    return self.op("buffer.fill_range",[v[0],self.c(0,"usize"),self.cast(v[1],"usize"),self.c(0,"u8")])
            return super().expr(node)
    total=total_scalar_functions(nodes);helpers=[]
    for node in nodes:
        b=WordBuilder(node,names,signatures,total);b.statements(node.body)
        helpers.append(dict(name=names[node.name],params=[b.param(x) for x in b.params],returns=[b.returns],
            effects=["read","write","trap"],entry="b0",blocks=b.blocks))
    helper_names={fn["name"] for fn in helpers}
    compacted=compact_authoring_cfg(dict(schema="hepta.hia.program.v9",module="stage2_helpers",functions=helpers+imported))["functions"]
    helpers=[fn for fn in compacted if fn["name"] in helper_names]
    require(len(helpers)==len(helper_names),"helper compaction changed function inventory")
    resources=resource_functions(names,signatures)
    prefix="hia-asm.v1 hepta.hia.program.v9 selfhost_elf\n"+"".join(f.text() for f in resources)
    tail=render_assembly(dict(schema="hepta.hia.program.v9",module="selfhost_elf",functions=helpers+imported))
    source=(prefix+tail.split("\n",1)[1]).encode()
    checked=assemble_program(source).as_dict()
    require(checked["module"]=="selfhost_elf","explicit owned ELF profile missing")
    functions=checked["functions"]
    for record,proof in zip(components,proofs):
        got=[fn for fn in functions if fn["name"] in proof["function_mapping"].values()]
        expected=loaded[record["name"]][1]["functions"]
        require(renamed(got,{v:k for k,v in proof["function_mapping"].items()})==expected,"assembled import changed original function")
    stats=dict(functions=len(functions),blocks=sum(len(f["blocks"]) for f in functions),
        operations=sum(len(b["ops"]) for f in functions for b in f["blocks"]),
        assembly_bytes=len(source),maximum_block_parameters=max(len(b["params"]) for f in functions for b in f["blocks"]))
    require(stats["functions"]<=128 and stats["blocks"]<=1536 and stats["operations"]<=8192
            and len(source)<=1048576 and stats["maximum_block_parameters"]<=16,"original compiler budget exceeded")
    require(all(len(f["blocks"])<=256 for f in functions),"original per-function block budget exceeded")
    inputs={}
    for module in tuple(sys.modules.values()):
        filename=getattr(module,"__file__",None)
        if filename:
            path=Path(filename).resolve()
            if path.is_relative_to(a.hepta) and path.is_file():
                name=str(path.relative_to(a.hepta));identity=PIN(path.read_bytes())
                require(name in dependencies["files"] and identity==dependencies["files"][name]["identity"],"undeclared Hepta module: "+name)
                inputs[name]=identity
    require(a.components.read_bytes()==component_raw and (here/"stage2.pseudo").read_bytes()==pseudo,"authoring input drift")
    for raw,_,path in loaded.values():require(path.read_bytes()==raw,"terminal component drift")
    author_inputs={name:PIN((here/name).read_bytes()) for name in ("author_stage2.py","resource_author.py","stage2_resources.py")}
    a.output.mkdir(parents=True,exist_ok=False)
    (a.output/"source_map_stage2_indexed_v1.hepta").write_bytes(source)
    (a.output/"resource-wrapper.hepta").write_text(prefix)
    record=dict(schema="hepta.runtime.source-map-stage2-indexed.composition.v1",status="PASS",hepta_commit=COMMIT,
        source=PIN(source),pseudo=PIN(pseudo),author_inputs=author_inputs,component_manifest=PIN(component_raw),
        stats=stats,components=proofs,hepta_loaded_inputs=inputs,explicit_owned_elf_profile=True,
        allocator_imports=["calloc","free"],component_instructions_removed=0,component_functions_removed=0,
        original_budget_overrides=False,public_route_registered=False,production_qualified=False,
        whole_runtime_replaced=False,old_stack_removal_qualified=False)
    (a.output/"COMPOSITION.json").write_text(json.dumps(record,sort_keys=True,indent=2)+"\n")
    print(json.dumps(dict(status="PASS",source=record["source"],stats=stats),sort_keys=True),flush=True)
if __name__=="__main__":main()
