#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Add full JSON string quoting while retaining every frozen Python JSON function."""
from pathlib import Path
import argparse,copy,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def outputs(runtime,hepta):
 r=runtime.resolve(strict=True);path=r/"authoring/public_publication_v1/source_support.py"
 sp=importlib.util.spec_from_file_location("python_json_string_support",path);s=importlib.util.module_from_spec(sp);sp.loader.exec_module(s);api=s.tools(hepta)
 Builder,compact,total_functions,assemble,render=api
 raw=(r/"native/host_python_json.hepta").read_bytes();assert s.SHA(raw)=="bb8c84ec9c4f97e10402b37a609a5ffbfbf069260995442008328bf04befb2dc"
 meta=json.loads((r/"native/host_python_json_composition.json").read_bytes());original=assemble(raw).as_dict();old={f["name"]:f for f in original["functions"]};assert len(old)==63
 constants=dict(meta["constants"],STRING_REQUEST=s.WORD("HPJQRQ01"),STRING_RESPONSE=s.WORD("HPJQRS01"))
 pseudo=(HERE/"python_json_string.pseudo").read_text();nodes=s.parsed_nodes(pseudo,constants);names={n.name:"f"+str(i)for i,n in enumerate(nodes)}
 signatures={n.name:([p.annotation.id for p in n.args.args],n.returns.id)for n in nodes}
 ordered=sorted(old,key=lambda n:int(n[1:]));mapping={name:"f"+str(len(nodes)+i)for i,name in enumerate(ordered)};inverse={v:k for k,v in mapping.items()}
 for name,target in meta["aliases"].items():
  alias="original_"+name if name in names else name
  names[alias]=mapping[target];signatures[alias]=s.signature(old[target])
 imports=[];proofs={}
 for name in ordered:
  f=copy.deepcopy(old[name]);f["name"]=mapping[name]
  for block in f["blocks"]:
   for op in block["ops"]:
    if op["op"]=="call":op["attrs"]["function"]=mapping[op["attrs"]["function"]]
  back=copy.deepcopy(f);back["name"]=inverse[back["name"]]
  for block in back["blocks"]:
   for op in block["ops"]:
    if op["op"]=="call":op["attrs"]["function"]=inverse[op["attrs"]["function"]]
  assert back==old[name];proofs[name]={"destination":mapping[name],"complete_inverse_ast_sha256":s.SHA(s.CANON(back))};imports.append(f)
 generated=[];total=total_functions(nodes)
 for node in nodes:
  b=Builder(node,names,signatures,total);b.statements(node.body);generated.append({"name":names[node.name],"params":[b.param(p)for p in b.params],"returns":[b.returns],"effects":["read","write","trap"],"entry":"b0","blocks":b.blocks})
 document=compact(dict(schema=original["schema"],module="runtime_host_python_json_string_v1",functions=generated+imports));document["functions"]=document["functions"][:len(nodes)]+imports
 output,stats=s.checked_program(api,document)
 proof={"schema":"hepta.runtime.host-python-json-string.author.v1","source":s.identity(output),**stats,"aliases":names,"constants":constants,"whole_original_source":s.identity(raw),"all_63_original_function_inverse_exact":proofs,"no_original_call_redirects":True,"string_request":"HPJQRQ01/32 version,full UTF8-surrogatepass byte length,zero + complete text","string_response":"HPJQRS01/32 version,complete JSON fragment bytes,zero + quoted ensure_ascii text","original_HPJSRQ01_and_HPJFRQ01_domains_retained":True,"growth":"HGRWS002 same original kind1 work/kind2 output","compiler_limits_unchanged":True,"author":s.identity(Path(__file__).read_bytes()),"pseudo":s.identity(pseudo.encode()),"actual_qualified":False,"whole_public_Host_qualified":False}
 return {"host_python_json_string.hepta":output,"host_python_json_string_composition.json":s.ENCODE(proof)},proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime,a.hepta);a.output.mkdir(parents=True,exist_ok=False)
 for name,raw in files.items():(a.output/name).write_bytes(raw)
 print(json.dumps({k:proof[k]for k in("source","functions","blocks","operations")}),flush=True)
if __name__=="__main__":main()
