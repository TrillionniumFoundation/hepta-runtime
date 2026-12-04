#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Add an explicit Process typed projection domain while retaining the complete old API."""
from pathlib import Path
import argparse,copy,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ["runtime","hepta","output"]:p.add_argument("--"+name,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 spec=importlib.util.spec_from_file_location("process_projection_support",r/"authoring/public_publication_v1/source_support.py");s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s);api=s.tools(a.hepta);assemble,render=api[3:]
 raw=(r/"native/process_public_params.hepta").read_bytes();assert s.SHA(raw)=="34fbbf03ac7b7e37a2195c1ff8210538e59be58b69865d18bc6c59673d7bedca"
 comp_raw=(r/"native/process_public_params_composition.json").read_bytes();assert s.SHA(comp_raw)=="b4834d2c32d8cc7ce9b323873c2db7ec6e7113c53c6d786389fb5bd3ab557789";prior=json.loads(comp_raw)
 parser_raw=(r/"tests/hia_native/bellman_params_ci/source/native/bellman_params.names.json").read_bytes();assert s.SHA(parser_raw)=="3de9b7c447dc66af58162000679031776f96039cf5188358f80335bd7e118de6";parser_names=json.loads(parser_raw)
 before=assemble(raw).as_dict();old={f["name"]:f for f in before["functions"]};n=len(old);assert set(old)=={"f"+str(i)for i in range(n)}
 seed=copy.deepcopy(before);retained=copy.deepcopy(old["f0"]);retained["name"]="f"+str(n);seed["functions"].append(retained)
 projected=copy.deepcopy(old["f0"]);projected["name"]="f"+str(n+1);changes=0
 for block in projected["blocks"]:
  for op in block["ops"]:
   if op["op"]=="const" and op["attrs"].get("value")==s.WORD("HPRPRQ01"):
    op["attrs"]["value"]=s.WORD("HPRPPQ01");changes+=1
 assert changes==1
 restore=copy.deepcopy(projected);restore["name"]="f0"
 for block in restore["blocks"]:
  for op in block["ops"]:
   if op["op"]=="const" and op["attrs"].get("value")==s.WORD("HPRPPQ01"):op["attrs"]["value"]=s.WORD("HPRPRQ01")
 assert restore==old["f0"];seed["functions"].append(projected)
 aliases=dict(prior["aliases"],retained_typed=retained["name"],project_typed=projected["name"],decoded=prior["imports_inverse_ast_exact"][parser_names["decoded"]]["destination"])
 constants=dict(P=16384,HOST_FIELD=prior["field_ids"]["host"],JOB_FIELD=prior["field_ids"]["job_id"],INVALID=0xffffffff,CAPACITY=0xfffffffe,GROW=0xffffffd0,GROW_MAGIC=s.WORD("HGRWS002"),PROJECT_REQUEST=s.WORD("HPRPPQ01"),PROJECT_RESULT=s.WORD("HPRPXR01"))
 result,names,proof=s.compile_delta(api,render(seed).encode(),aliases,(HERE/"typed_projection.pseudo").read_text(),constants,"runtime_process_typed_projection")
 after=assemble(result).as_dict();now={f["name"]:f for f in after["functions"]}
 for name,f in old.items():
  if name!="f0":assert now[name]==f,name
 restored=copy.deepcopy(now[retained["name"]]);restored["name"]="f0";assert restored==old["f0"]
 assert now[projected["name"]]==projected
 inverse=copy.deepcopy(after);inverse["module"]=before["module"];inverse["functions"]=[copy.deepcopy(old["f0"])if f["name"]=="f0"else f for f in after["functions"]if f["name"]in old]
 assert inverse==before and render(inverse).encode()==raw
 proof.update(schema="hepta.runtime.process-typed-projection.author.v1",aliases=names,original=s.identity(raw),original_composition=s.identity(comp_raw),whole_original_program_inverse_exact=True,
  original_request_domain="HPRPRQ01: entire old result and buffers unchanged",projection_request="HPRPPQ01: otherwise same64-byte input header",projection_success="HPRPXR01:128-byte header then decoded host and job_id",
  header_offsets={"payload_length":16,"method":24,"host_present":32,"host_length":40,"job_id_present":48,"job_id_length":56},projection_methods={"host":[1,2,3,4,5,6,7,8,9,10],"job_id":[2,3,4,5]},
  typed_error_bytes_unchanged=True,canonical_original_Value_required=True,growth="HGRWS002 raw0xffffffd0 kind1/2 exact extent@16",public_slot=111,public_business_qualified=False)
 (out/"process_typed_projection.hepta").write_bytes(result);(out/"process_typed_projection_composition.json").write_bytes(s.ENCODE(proof))
 print(json.dumps({k:proof[k]for k in ["source","functions","blocks","operations"]}),flush=True)
if __name__=="__main__":main()
