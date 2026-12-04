#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Preserve the complete UTF-8 observation owner and add ASCII/filesystem byte domains."""
from pathlib import Path
import argparse,copy,hashlib,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def outputs(runtime,hepta):
 r=runtime.resolve(strict=True);spec=importlib.util.spec_from_file_location("observation_codec_support",r/"authoring/public_publication_v1/source_support.py")
 support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
 old=(r/"native/host_observation_text.hepta").read_bytes()
 assert support.SHA(old)=="310ed788abd5961f5efef0ede4e0f109a9543ba92454dabf92adecc479228878"
 aliases=json.loads((r/"native/host_observation_text_composition.json").read_bytes())["aliases"]
 roots={("prior_entry" if name=="entry" else name):value for name,value in aliases.items()}
 pseudo=(HERE/"codec.pseudo").read_text()
 api=support.tools(hepta)
 raw,names,proof=support.compile_new(api,old,roots,pseudo,
  {"OLD_REQUEST":support.WORD("HOBTRQ01"),"REQUEST":support.WORD("HOBERQ01"),"RESPONSE":support.WORD("HOBERS01"),"INVALID":0xffffffff,"SHORT":0xfffffffe},"runtime_host_observation_codec")
 before=api[3](old).as_dict();current=api[3](raw).as_dict()
 inverse={row["destination"]:name for name,row in proof["imports_inverse_ast_exact"].items()}
 assert len(inverse)==len(before["functions"])==9
 restored=[]
 for f in current["functions"]:
  if f["name"] not in inverse:continue
  f=copy.deepcopy(f);f["name"]=inverse[f["name"]]
  for block in f["blocks"]:
   for op in block["ops"]:
    if op["op"]=="call":op["attrs"]["function"]=inverse[op["attrs"]["function"]]
  restored.append(f)
 restored.sort(key=lambda f:int(f["name"][1:]))
 document=dict(before);document["functions"]=restored
 assert document==before and api[4](document).encode()==old
 proof["whole_predecessor_inverse"]={**support.identity(old),"functions":9,"exact_complete_bytes":True}
 proof.update(schema="hepta.runtime.host-observation-codec.author.v1",aliases=names,complete_utf8_predecessor=support.identity(old),
  complete_predecessor_roots=roots,old_request_domain_delegates_to_original_entry=True,
  ascii_error_reason=4,filesystem_output="UTF-8 with surrogatepass representation of original os.fsdecode codepoints; no newline or whitespace conversion",
  startup_selection_qualified=False,complete_hardware_network_public_qualified=False,
  author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()))
 return {"host_observation_codec.hepta":raw,"host_observation_codec_composition.json":support.ENCODE(proof)},proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime,a.hepta);a.output.mkdir(parents=True,exist_ok=False)
 for n,raw in files.items():(a.output/n).write_bytes(raw)
 print(json.dumps({k:proof[k] for k in ("source","functions","blocks","operations")}))
if __name__=="__main__":main()
