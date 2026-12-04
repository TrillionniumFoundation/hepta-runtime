#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Serialize explicit known Values without invoking the RawValue parser."""
from pathlib import Path
import argparse,copy,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
PINS={"native/serde_json.hepta":"ef9dd3a567acf523257c4245c022b8cefa9b3ddb83075e826f129b1a1f341d18","native/typed_result_json.hepta":"a9dfe2fec3f35b2ef2bcfaec56229007c75301cccb06a96a36691dc361aa0bec"}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["runtime","hepta","output"]:p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 spec=importlib.util.spec_from_file_location("known_value_support",r/"authoring/public_publication_v1/source_support.py");s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)
 api=s.tools(a.hepta);Builder,compact,total_functions,assemble,render=api
 constants=dict(INVALID=0xffffffff,CAPACITY=0xfffffffe,RESOURCE=0xfffffffc,GROW=0xffffffd0,MAXIMUM=2**64-1,REQUEST=s.WORD("HJVGRQ01"),KNOWN_REQUEST=s.WORD("HJVGKQ01"),RESPONSE=s.WORD("HJVPRS01"),GROW_MAGIC=s.WORD("HGRWS002"))
 nodes=s.parsed_nodes((HERE/"value_graph.pseudo").read_text(),constants);names={n.name:"f"+str(i)for i,n in enumerate(nodes)}
 signatures={n.name:([v.annotation.id for v in n.args.args],n.returns.id)for n in nodes}
 imports=[];proofs=[]
 for relative,roots in [("native/serde_json.hepta",dict(get="f14",put="f15",read64="f21",format_bits="f16",quote="f39")),("native/typed_result_json.hepta",dict(utf8="f70"))]:
  raw=(r/relative).read_bytes();assert s.SHA(raw)==PINS[relative];old={f["name"]:f for f in assemble(raw).as_dict()["functions"]}
  selected=set();todo=list(roots.values())
  while todo:
   name=todo.pop()
   if name in selected:continue
   selected.add(name);todo.extend(op["attrs"]["function"]for b in old[name]["blocks"]for op in b["ops"]if op["op"]=="call")
  ordered=sorted(selected,key=lambda n:int(n[1:]));mapping={n:"f"+str(len(nodes)+len(imports)+i)for i,n in enumerate(ordered)};inverse={v:k for k,v in mapping.items()};rows={}
  for alias,name in roots.items():assert alias not in names;names[alias]=mapping[name];signatures[alias]=s.signature(old[name])
  for name in ordered:
   f=copy.deepcopy(old[name]);f["name"]=mapping[name]
   for b in f["blocks"]:
    for op in b["ops"]:
     if op["op"]=="call":op["attrs"]["function"]=mapping[op["attrs"]["function"]]
   restored=copy.deepcopy(f);restored["name"]=inverse[f["name"]]
   for b in restored["blocks"]:
    for op in b["ops"]:
     if op["op"]=="call":op["attrs"]["function"]=inverse[op["attrs"]["function"]]
   assert restored==old[name];rows[name]=dict(destination=mapping[name],ast_sha256=s.SHA(s.CANON(restored)));imports.append(f)
  proofs.append(dict(path=relative,source=s.identity(raw),roots=roots,whole_transitive_closure_inverse_exact=rows))
 new=[];total=total_functions(nodes)
 for n in nodes:
  b=Builder(n,names,signatures,total);b.statements(n.body);new.append(dict(name=names[n.name],params=[b.param(v)for v in b.params],returns=[b.returns],effects=["read","write","trap"],entry="b0",blocks=b.blocks))
 document=compact(dict(schema="hepta.hia.program.v8",module="runtime_known_value_graph",functions=new+imports));document["functions"]=document["functions"][:len(new)]+imports
 raw,stats=s.checked_program(api,document)
 proof=dict(schema="hepta.runtime.known-value-graph.author.v1",source=s.identity(raw),**stats,aliases=names,constants=constants,imports=proofs,
  request=dict(magic="HJVGRQ01",version=1,header_bytes=64,mode_offset=16,node_count_offset=24,root_index=0,data_bytes_offset=40,node_bytes=64,node_fields=["kind","scalar_or_data_offset","length_or_child_count","exclusive_subtree_end","reserved_zero","key_data_offset","key_data_length","reserved_zero"],node_kinds=["null","bool","i64_bits","u64","finite_f64_bits","UTF8_string","array","object"],payload="preorder node records then UTF8 data"),
  known_number_domain=dict(magic="HJVGKQ01",additional_kind=8,scope="Already admitted canonical known-Value numeric lexeme; no decimal-to-float reinterpretation and no raw JSON Value admission claim"),
  response=dict(magic="HJVPRS01",header_bytes=64,entry_return=64,payload_length_offset=16,complete_extent="64+payload_length",mode_offset=8,node_count_offset=24),
  growth="HGRWS002 kind1 workspace/kind2 output exact extent",object_order="raw UTF8 key order equals original Rust BTreeMap String order; duplicate known keys rejected",depth_limit=None,input_byte_limit=None,whole_original_sources_unchanged=True,rawvalue_parser_called=False,public_business_qualified=False,runtime_python_required=False,runtime_rust_required=False)
 (out/"known_value_graph.hepta").write_bytes(raw);(out/"known_value_graph_composition.json").write_bytes(s.ENCODE(proof))
 print(json.dumps({k:proof[k]for k in ["source","functions","blocks","operations"]}),flush=True)
if __name__=="__main__":main()
