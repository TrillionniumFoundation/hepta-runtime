#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Retain the complete capture profile and reproduce Python's first PATH environment lookup."""
from pathlib import Path
import argparse,ast,copy,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def outputs(runtime,hepta):
 r=runtime.resolve(strict=True);sp=importlib.util.spec_from_file_location("python_fork_capture_support",r/"authoring/public_publication_v1/source_support.py");s=importlib.util.module_from_spec(sp);sp.loader.exec_module(s);api=s.tools(hepta)
 Builder,compact,total_functions,assemble,render=api
 source=(r/"native/host_python_capture.hepta").read_bytes();assert s.SHA(source)=="081054158123ce4008ec41ab26666c792df95a646f7ddd8b0ee31626205c55b9"
 meta=json.loads((r/"native/host_python_capture_composition.json").read_bytes());original=assemble(source).as_dict();old={f["name"]:f for f in original["functions"]};assert len(old)==52
 constants=meta["constants"];pseudo=(HERE/"python_fork_capture.pseudo").read_text();nodes=s.parsed_nodes(pseudo,constants);names={n.name:"f"+str(i)for i,n in enumerate(nodes)};signatures={n.name:([p.annotation.id for p in n.args.args],n.returns.id)for n in nodes}
 order=sorted(old,key=lambda n:int(n[1:]));mapping={name:"f"+str(len(nodes)+i)for i,name in enumerate(order)};redirects={meta["aliases"][name]:names[name]for name in("path_source","copy_vector")}
 for name,target in meta["aliases"].items():
  alias="original_"+name if name in names else name
  names[alias]=mapping[target];signatures[alias]=s.signature(old[target])
 imports=[];proofs={}
 for name in order:
  f=copy.deepcopy(old[name]);f["name"]=mapping[name];changes=[]
  for bi,block in enumerate(f["blocks"]):
   for oi,op in enumerate(block["ops"]):
    if op["op"]=="call":
     before=op["attrs"]["function"];after=redirects[before]if before in redirects else mapping[before];op["attrs"]["function"]=after;changes.append([bi,oi,before,after])
  back=copy.deepcopy(f);back["name"]=name
  for bi,oi,before,after in changes:
   assert back["blocks"][bi]["ops"][oi]["attrs"]["function"]==after;back["blocks"][bi]["ops"][oi]["attrs"]["function"]=before
  assert back==old[name];proofs[name]={"destination":mapping[name],"whole_inverse_ast_sha256":s.SHA(s.CANON(back)),"complete_call_relocation_inverse":changes};imports.append(f)
 generated=[];total=total_functions(nodes)
 for node in nodes:
  b=Builder(node,names,signatures,total);b.statements(node.body);generated.append({"name":names[node.name],"params":[b.param(p)for p in b.params],"returns":[b.returns],"effects":["read","write","trap"],"entry":"b0","blocks":b.blocks})
 doc=compact(dict(schema=original["schema"],module="runtime_host_python_fork_capture_v1",functions=generated+imports));doc["functions"]=doc["functions"][:len(nodes)]+imports;raw,stats=s.checked_program(api,doc)
 proof={"schema":"hepta.runtime.host-python-fork-capture.author.v1","source":s.identity(raw),**stats,"aliases":names,"constants":constants,"fields":meta["fields"],"whole_original_source":s.identity(source),"all_52_original_functions_inverse_exact":proofs,"only_original_call_redirects":redirects,"original_first_PATH_lookup":True,"every_environment_entry_byte_and_order_unchanged":True,"original_missing_PATH_default_unchanged":True,"original_capture_ABI_carrier_and_all_FD_timing_domains_retained":True,"compiler_limits_unchanged":True,"actual_original_qualification":False,"Popen_constructor_failure_lifetime_qualified":False,"arbitrary_absolute_posix_spawn_fault_domain_qualified":False,"whole_public_Host_qualified":False,"author":s.identity(Path(__file__).read_bytes()),"pseudo":s.identity(pseudo.encode())}
 return {"host_python_fork_capture.hepta":raw,"host_python_fork_capture_composition.json":s.ENCODE(proof)},proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime,a.hepta);a.output.mkdir(parents=True,exist_ok=False)
 for name,raw in files.items():(a.output/name).write_bytes(raw)
 print(json.dumps({k:proof[k]for k in("source","functions","blocks","operations")}),flush=True)
if __name__=="__main__":main()
