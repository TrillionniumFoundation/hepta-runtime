#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compose known compact Value bytes with the complete retained graph formatter."""
from pathlib import Path
import argparse,ast,copy,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
GRAPH_PIN="cc08998cdc455b4a6e593225db5313462c43bff82329359c329ffaee920d196c"
GRAPH_COMP_PIN="020174cd132a54cd7acf1ac926f3f0d4c115791bb137b1064f5ba117317fde13"
GRAPH_PSEUDO_PIN="082cf77ef7bd00cff63d89c9a8ecd312daf38e404b7485417c120a0c515b8cd0"
PARSER_PIN="e4f02f4bba338b1a77bb60319f39576471138bc5596280856c374fc3921d712e"
PARSER_NAMES_PIN="3de9b7c447dc66af58162000679031776f96039cf5188358f80335bd7e118de6"
PARSER_AUTHOR_PIN="a14be46ce74b6441430fb076bdf26c6ea529434bc37008d0966ec72d8cc59b78"
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["runtime","hepta","output"]:p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 spec=importlib.util.spec_from_file_location("known_json_support",r/"authoring/public_publication_v1/source_support.py");s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s);api=s.tools(a.hepta);assemble,render=api[3:]
 graph=(r/"native/known_value_graph.hepta").read_bytes();assert s.SHA(graph)==GRAPH_PIN
 comp=(r/"native/known_value_graph_composition.json").read_bytes();assert s.SHA(comp)==GRAPH_COMP_PIN;aliases=json.loads(comp)["aliases"]
 graph_pseudo=(HERE/"value_graph.pseudo").read_bytes();assert s.SHA(graph_pseudo)==GRAPH_PSEUDO_PIN
 before=assemble(graph).as_dict();old={f["name"]:f for f in before["functions"]};seed=copy.deepcopy(before)
 retained=copy.deepcopy(old["f0"]);retained["name"]="f"+str(len(seed["functions"]));seed["functions"].append(retained);aliases=dict(aliases,retained_graph=retained["name"])
 parser_raw=(r/"tests/hia_native/bellman_params_ci/source/native/bellman_params.hepta").read_bytes();assert s.SHA(parser_raw)==PARSER_PIN
 names_raw=(r/"tests/hia_native/bellman_params_ci/source/native/bellman_params.names.json").read_bytes();assert s.SHA(names_raw)==PARSER_NAMES_PIN;pn=json.loads(names_raw)
 pa=(r/"tests/hia_native/bellman_params_ci/source/native/bellman_params.author.txt").read_bytes();assert s.SHA(pa)==PARSER_AUTHOR_PIN
 original={f["name"]:f for f in assemble(parser_raw).as_dict()["functions"]}
 roots=dict(scan_json=pn["scan"],parse_json=pn["parse"],parsed_node=pn["node"],json_decoded=pn["decoded"])
 selected=set();todo=list(roots.values())
 while todo:
  name=todo.pop()
  if name in selected:continue
  selected.add(name);todo.extend(op["attrs"]["function"]for b in original[name]["blocks"]for op in b["ops"]if op["op"]=="call")
 ordered=sorted(selected,key=lambda n:int(n[1:]));mapping={name:"f"+str(len(seed["functions"])+i)for i,name in enumerate(ordered)};inverse={v:k for k,v in mapping.items()}
 edits={};offsets={16384+i:9216+i for i in [0,8,16,24,40,48,56,64,72,80]}
 for name in ordered:
  f=copy.deepcopy(original[name]);f["name"]=mapping[name];changes=[]
  for bi,b in enumerate(f["blocks"]):
   for oi,op in enumerate(b["ops"]):
    if op["op"]=="call":op["attrs"]["function"]=mapping[op["attrs"]["function"]]
    if op["op"]=="const"and op["attrs"].get("value")in offsets:
     oldvalue=op["attrs"]["value"];op["attrs"]["value"]=offsets[oldvalue];changes.append([bi,oi,oldvalue,op["attrs"]["value"]])
  edits[name]=changes;seed["functions"].append(f)
 for alias,name in roots.items():aliases[alias]=mapping[name]
 # Classify only the already-admitted numeric word; preserve it byte for byte.
 # Import the complete original classifier closure, reusing exact graph math.
 serde_raw=(r/"native/serde_json.hepta").read_bytes();serde_pin="ef9dd3a567acf523257c4245c022b8cefa9b3ddb83075e826f129b1a1f341d18";assert s.SHA(serde_raw)==serde_pin
 serde={f["name"]:f for f in assemble(serde_raw).as_dict()["functions"]}
 graph_serde=next(x for x in json.loads(comp)["imports"]if x["path"]=="native/serde_json.hepta")
 nm={name:item["destination"]for name,item in graph_serde["whole_transitive_closure_inverse_exact"].items()}
 numeric=set();todo=["f3"]
 while todo:
  name=todo.pop()
  if name in numeric:continue
  numeric.add(name);todo.extend(op["attrs"]["function"]for b in serde[name]["blocks"]for op in b["ops"]if op["op"]=="call")
 missing=sorted(numeric-set(nm),key=lambda n:int(n[1:]))
 nm.update({name:"f"+str(len(seed["functions"])+i)for i,name in enumerate(missing)})
 ni={v:k for k,v in nm.items()}
 for name in missing:
  f=copy.deepcopy(serde[name]);f["name"]=nm[name]
  for b in f["blocks"]:
   for op in b["ops"]:
    if op["op"]=="call":op["attrs"]["function"]=nm[op["attrs"]["function"]]
  seed["functions"].append(f)
 aliases["classify_known"]=nm["f3"]
 wanted=["link_children","compare_key","sort_map","render_tree","emit_node"]
 tree=ast.parse(graph_pseudo);original_nodes={n.name:n for n in tree.body if isinstance(n,ast.FunctionDef)}
 renames={n:"json_"+n for n in wanted}
 class Adapt(ast.NodeTransformer):
  def visit_FunctionDef(self,node):
   self.generic_visit(node);node.name=renames[node.name];return node
  def visit_Call(self,node):
   self.generic_visit(node)
   if isinstance(node.func,ast.Name):
    if node.func.id=="read64":
     assert isinstance(node.args[0],ast.Name)and node.args[0].id=="s"
     node.func.id="graph_read";node.args[0]=ast.Name("w",ast.Load())
    elif node.func.id=="byte"and isinstance(node.args[0],ast.Name)and node.args[0].id=="s":node.args[0]=ast.Name("w",ast.Load())
    elif node.func.id in renames:node.func.id=renames[node.func.id]
   return node
 class Undo(ast.NodeTransformer):
  def visit_FunctionDef(self,node):
   self.generic_visit(node);node.name={v:k for k,v in renames.items()}[node.name];return node
  def visit_Call(self,node):
   self.generic_visit(node)
   if isinstance(node.func,ast.Name):
    if node.func.id=="graph_read":node.func.id="read64";node.args[0]=ast.Name("s",ast.Load())
    elif node.func.id=="byte"and isinstance(node.args[0],ast.Name)and node.args[0].id=="w":node.args[0]=ast.Name("s",ast.Load())
    elif node.func.id in renames.values():node.func.id={v:k for k,v in renames.items()}[node.func.id]
   return node
 adapted=[]
 for name in wanted:
  n=ast.fix_missing_locations(Adapt().visit(copy.deepcopy(original_nodes[name])))
  restored=Undo().visit(copy.deepcopy(n));assert ast.dump(restored)==ast.dump(original_nodes[name]),name;adapted.append(ast.unparse(n))
 pseudo=(HERE/"value_json.pseudo").read_text()+"\n\n"+"\n\n".join(adapted)+"\n"
 constants=dict(INVALID=0xffffffff,CAPACITY=0xfffffffe,RESOURCE=0xfffffffc,GROW=0xffffffd0,MAXIMUM=2**64-1,PARSE_STATE=9216,JSON_REQUEST=s.WORD("HJVJQ001"),KNOWN_REQUEST=s.WORD("HJVGKQ01"),RESPONSE=s.WORD("HJVPRS01"))
 raw,allnames,proof=s.compile_delta(api,render(seed).encode(),aliases,pseudo,constants,"runtime_known_value_json")
 doc=assemble(raw).as_dict();current={f["name"]:f for f in doc["functions"]};override=0
 for block in current[mapping[pn["value"]]]["blocks"]:
  for op in block["ops"]:
   if op["op"]=="call"and op["attrs"]["function"]==mapping[pn["key_order"]]:
    op["attrs"]["function"]=allnames["parser_key_order"];override+=1
 assert override==1
 raw,stats=s.checked_program(api,doc);now={f["name"]:f for f in assemble(raw).as_dict()["functions"]}
 for name,fn in old.items():
  if name!="f0":assert now[name]==fn,name
 restore=copy.deepcopy(now[retained["name"]]);restore["name"]="f0";assert restore==old["f0"]
 original_graph=copy.deepcopy(doc);original_graph["module"]=before["module"];original_graph["functions"]=[copy.deepcopy(old["f0"])if f["name"]=="f0"else f for f in doc["functions"]if f["name"]in old]
 assert original_graph==before and render(original_graph).encode()==graph
 imported={}
 for name in ordered:
  f=copy.deepcopy(now[mapping[name]]);f["name"]=name
  for b in f["blocks"]:
   for op in b["ops"]:
    if op["op"]=="call":
     if op["attrs"]["function"]==allnames["parser_key_order"]:op["attrs"]["function"]=pn["key_order"]
     else:op["attrs"]["function"]=inverse[op["attrs"]["function"]]
  for bi,oi,oldvalue,newvalue in edits[name]:
   op=f["blocks"][bi]["ops"][oi];assert op["attrs"]["value"]==newvalue;op["attrs"]["value"]=oldvalue
  assert f==original[name],name
  imported[name]=dict(destination=mapping[name],parser_state_relocation=edits[name],inverse_ast_sha256=s.SHA(s.CANON(f)))
 numeric_imports={}
 for name in sorted(numeric,key=lambda n:int(n[1:])):
  f=copy.deepcopy(now[nm[name]]);f["name"]=name
  for b in f["blocks"]:
   for op in b["ops"]:
    if op["op"]=="call":op["attrs"]["function"]=ni[op["attrs"]["function"]]
  assert f==serde[name],name
  numeric_imports[name]=dict(destination=nm[name],reused_original_graph=name not in missing,inverse_ast_sha256=s.SHA(s.CANON(f)))
 proof.update(schema="hepta.runtime.known-value-json.author.v1",source=s.identity(raw),**stats,aliases=allnames,whole_original_graph_inverse_exact=True,original_graph=s.identity(graph),original_graph_composition=s.identity(comp),original_graph_pseudo=s.identity(graph_pseudo),parser_source=s.identity(parser_raw),parser_author=s.identity(pa),number_source=s.identity(serde_raw),number_imports_inverse_ast_exact=numeric_imports,number_policy="original classifier and original shortest formatter verify canonicality; the original known numeric word is emitted unchanged",parser_imports_inverse_ast_exact=imported,parser_adaptations=["P16384 moved to P9216 without changing parser operations","canonical ascending-key callback moved to the retained graph's complete UTF8-key sort and duplicate rejection","source arithmetic and finite input profile retain original32-bit packed scan counts"],graph_helpers_pseudo_inverse_exact=wanted,
  request=dict(magic="HJVJQ001",header_bytes=64,version_offset=8,version=1,mode_offset=16,json_bytes_offset=24,reserved_zero_offsets=[32,40,48,56],payload="already admitted compact known Value bytes; scalar numeric lexemes retain their original Value Serialize identity"),
  response=dict(magic="HJVPRS01",entry_return=64,header_bytes=64,payload_length_offset=16,complete_extent="64+payload_length",mode_offset=8,node_count_offset=24),
  growth="HGRWS002 kind1 workspace/kind2 output exact needed",rawvalue_parser_called=False,public_slot=114,original_graph_entry_retained=True,runtime_python_required=False,runtime_rust_required=False,public_business_qualified=False)
 (out/"known_value_json.hepta").write_bytes(raw);(out/"known_value_json_composition.json").write_bytes(s.ENCODE(proof))
 print(json.dumps({k:proof[k]for k in ["source","functions","blocks","operations"]}),flush=True)
if __name__=="__main__":main()
