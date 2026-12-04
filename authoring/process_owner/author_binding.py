#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author exact complete ProcessStart RequestBinding serialization in HIA."""
from pathlib import Path
import argparse,copy,hashlib,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def module(name,path):
 spec=importlib.util.spec_from_file_location(name,path)
 value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 support=module("process_binding_support",r/"authoring/public_publication_v1/source_support.py")
 api=support.tools(a.hepta);assemble,render=api[3:]
 original=(r/"native/process_public_params.hepta").read_bytes()
 assert len(original)==191505 and support.SHA(original)=="34fbbf03ac7b7e37a2195c1ff8210538e59be58b69865d18bc6c59673d7bedca"
 composition=json.loads((r/"native/process_public_params_composition.json").read_bytes())
 before=assemble(original).as_dict();seed=copy.deepcopy(before);old=copy.deepcopy(seed["functions"][0])
 retained=copy.deepcopy(old);retained["name"]="f"+str(len(seed["functions"]));seed["functions"].append(retained)
 aliases=dict(composition["aliases"]);aliases["retained_typed_entry"]=retained["name"]
 imported=json.loads((r/"tests/hia_native/bellman_params_ci/source/native/bellman_params.names.json").read_bytes())
 aliases["decoded"]=composition["imports_inverse_ast_exact"][imported["decoded"]]["destination"]
 raw,names,proof=support.compile_delta(api,render(seed).encode(),aliases,(HERE/"binding.pseudo").read_text(),{"VALUE_RESULT":support.WORD("HPRVRS01")},"runtime_process_request_binding")
 after=assemble(raw).as_dict();now={f["name"]:f for f in after["functions"]}
 inverse=dict(schema=before["schema"],module=before["module"],functions=copy.deepcopy(after["functions"][:len(before["functions"])]))
 inverse["functions"][0]=copy.deepcopy(now[retained["name"]]);inverse["functions"][0]["name"]="f0"
 assert inverse==before and render(inverse).encode()==original
 jobs=(r/"src/mcp/runtime/jobs.rs").read_bytes()
 assert support.SHA(jobs)=="f3887a9d5cc8d997bff230be1296242c7bf0f110680a5e6479066b20f5ab8c0c"
 proof.update(schema="hepta.runtime.process-request-binding.author.v1",aliases=names,prior_source=support.identity(original),original_jobs=support.identity(jobs),whole_prior_inverse_exact=True,relocated_entry=retained["name"],input="unchanged HPRPRQ01 ProcessStart method 1 and complete Value domain",output="128-byte HPRVRS01; status 0 successful compact binding at +128 and payload bytes at +16, status 1 original typed descriptor at +40, status 2 required workspace at +24, status 3 exact required output at +24",hash_input="all and only successful payload bytes, no newline",business_validation=False,public_route=False)
 (out/"process_request_binding.hepta").write_bytes(raw)
 (out/"process_request_binding_composition.json").write_bytes(support.ENCODE(proof))
 print(json.dumps({k:proof[k] for k in ["source","functions","blocks","operations","whole_prior_inverse_exact"]}),flush=True)
if __name__=="__main__":main()
