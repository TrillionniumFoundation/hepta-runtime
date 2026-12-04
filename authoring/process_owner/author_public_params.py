#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author complete original Process, Checkpoint and Shell Value parameter types."""
import argparse,ast,importlib.util,json,sys
from pathlib import Path
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
PRIOR="tests/hia_native/bellman_params_ci/source/native"
def initialize(name,base,table,texts):
 source="def "+name+"(w:mutbuf) -> u64:\n";at=base
 for index,text in sorted(texts.items()):
  raw=text.encode();source+="    put(w,"+str(table+index*16)+","+str(at)+")\n    put(w,"+str(table+index*16+8)+","+str(len(raw))+")\n"
  for k in range(0,len(raw),8):source+="    put(w,"+str(at+k)+","+str(int.from_bytes(raw[k:k+8].ljust(8,bytes(1)),"little"))+")\n"
  at+=(len(raw)+7)//8*8
 assert at<65536
 return source+"    return 0\n"
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 spec=importlib.util.spec_from_file_location("process_public_params_support",r/"authoring/public_publication_v1/source_support.py")
 support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support);api=support.tools(a.hepta)
 schemas=json.loads((HERE/"schemas.json").read_bytes());bindings={}
 for name,sha in schemas["original_sources"].items():
  raw=(r/name).read_bytes();assert support.SHA(raw)==sha,name;bindings[name]=support.identity(raw)
 original=(r/PRIOR/"bellman_params.hepta").read_bytes();assert support.SHA(original)=="e4f02f4bba338b1a77bb60319f39576471138bc5596280856c374fc3921d712e"
 names=json.loads((r/PRIOR/"bellman_params.names.json").read_bytes())
 fields={};methods=schemas["methods"]
 for method in methods:
  for name,_,_ in method["fields"]:
   if name not in fields:fields[name]=len(fields)+1
 assert len(fields)<100 and [m["id"] for m in methods]==list(range(1,13))
 constants=dict(P=16384,META=8192,FIELDS=32768,SCHEMAS=34816,REQUEST=support.WORD("HPRPRQ01"),RESULT=support.WORD("HPRPRS01"),INVALID=0xffffffff,CAPACITY=0xfffffffe,MALFORMED=0xfffffffd)
 literals={i:n for n,i in fields.items()};literals.update({100+i:n for i,n in enumerate(("inspect","dump","restore","status","resume"))})
 init="def init_schemas(w:mutbuf) -> u64:\n"
 for method in methods:
  at=constants["SCHEMAS"]+method["id"]*512
  init+="    put(w,"+str(at)+","+str(len(method["fields"]))+")\n"
  init+="    put(w,"+str(at+8)+","+str(int(method.get("deny_unknown_fields",True)))+")\n"
  for index,(name,kind,required) in enumerate(method["fields"]):
   for offset,value in enumerate((fields[name],kind,int(required)|(2 if name in method.get("sequence_required",[f[0] for f in method["fields"] if f[2]]) else 0))):init+="    put(w,"+str(at+16+index*24+offset*8)+","+str(value)+")\n"
 init+="    return 0\n"
 pseudo=(HERE/"public_params.pseudo").read_text()+"\n"+initialize("init_fields",44032,32768,literals)+"\n"+init
 roots={n:names[n] for n in ("scan","node","text_is","key_is","children","read64","get","put","parse","classify","type_error","length_error","missing","unknown")}
 raw,aliases,proof=support.compile_new(api,original,roots,pseudo,constants,"runtime_process_public_params")
 proof.update(schema="hepta.runtime.process-public-params.author.v1",aliases=aliases,constants=constants,original_typed_parser=support.identity(original),original_sources=bindings,struct_schemas=methods,field_ids=fields,full_value_input_required=True,business_checks=False,permit_admission=False)
 (out/"process_public_params.hepta").write_bytes(raw);(out/"process_public_params_composition.json").write_bytes(support.ENCODE(proof))
 prior=(r/PRIOR/"bellman_params_diagnostic.hepta").read_bytes();assert support.SHA(prior)=="25e3a3fd54dbf13bd03a35f3daa589e255b951c4266442bf6bba932e7171f376"
 diag_names=json.loads((r/PRIOR/"bellman_params_diagnostic.names.json").read_bytes())
 old=ast.parse((r/PRIOR/"bellman_params_diagnostic.author.txt").read_text())
 nodes={n.name:n for n in old.body if isinstance(n,ast.FunctionDef)}
 texts={1:"invalid type: ",2:"invalid value: ",3:"invalid length ",4:"missing field `",5:"unknown field `",6:"unknown variant `",7:", expected ",9:"integer `",10:"floating point `",11:"null",12:"boolean `false`",13:"boolean `true`",14:"string ",15:"sequence",16:"map"}
 expected={m["id"]:"struct "+m["name"] for m in methods}
 expected.update({13:"a string",14:"a sequence",15:"a map",16:"a boolean",17:"u64",18:"u32",19:"u16",20:"u8",21:"string or map",22:"unit",23:"map with a single key",45:"fewer elements in array"})
 for m in methods:
  count=len(m["fields"]);expected[32+m["id"]]="struct "+m["name"]+" with "+str(count)+(" element" if count==1 else " elements")
  items=["`"+f[0]+"`" for f in m["fields"]]
  texts[300+m["id"]]=("one of "+", ".join(items)) if count>2 else " or ".join(items)
 texts[390]="one of `inspect`, `dump`, `restore`, `status`, `resume`"
 texts.update({100+k:v for k,v in expected.items()});texts.update({200+i:n for n,i in fields.items()})
 compile_source=ast.unparse(nodes["compile"]).replace("copy_workspace(","copy_range(")
 old="read64(s, 152) != 0";assert compile_source.count(old)==1
 compile_source=compile_source.replace(old,"(read64(s, 152) < 1 or read64(s, 152) > 12)")
 render=ast.unparse(nodes["render"]);assert render.count("emit_text(w, 306)")==1;render=render.replace("emit_text(w, 306)","emit_text(w, 390)")
 delta=compile_source+"\n"+ast.unparse(nodes["reply"])+"\n"+render+"\n"+(HERE/"public_diagnostic.pseudo").read_text()+"\n"+initialize("init_literals",40960,32768,texts)
 constants=dict(P=16384,MAX_FIELD=len(fields),PARAMS_MAGIC=support.WORD("HPRPRS01"),INPUT_MAGIC=support.WORD("HPRPRQ01"),OUTPUT_MAGIC=support.WORD("HPRPDR01"))
 new,nmap,rel=support.compile_delta(api,prior,diag_names,delta,constants,"runtime_process_public_diagnostic")
 rel.update(schema="hepta.runtime.process-public-diagnostic.author.v1",aliases=nmap,original=support.identity(prior),literal_text=texts,retained_finite_f64_and_unicode_debug=True,method_range=[1,12],field_ids=fields)
 (out/"process_public_diagnostic.hepta").write_bytes(new);(out/"process_public_diagnostic_composition.json").write_bytes(support.ENCODE(rel))
 print(json.dumps({"params":{k:proof[k] for k in ("source","functions","blocks","operations")},"diagnostic":{k:rel[k] for k in ("source","functions","blocks","operations")}}),flush=True)
if __name__=="__main__":main()
