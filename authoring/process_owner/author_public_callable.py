#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Keep complete Process typed and diagnostic owners behind the original HIA grow ABI."""
from pathlib import Path
import argparse,importlib.util,json,sys
sys.dont_write_bytecode=True
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["runtime","hepta","output"]:p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 spec=importlib.util.spec_from_file_location("process_callable_support",r/"authoring/public_publication_v1/source_support.py")
 s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s);api=s.tools(a.hepta)
 adapter=(r/"tests/hia_native/bellman_call_ci/adapter.pseudo").read_text()+"\ndef wide(value:u32) -> u64:\n    return value\n"
 constants=dict(INVALID=0xffffffff,CAPACITY=0xfffffffe,GROW=0xffffffd0,GROW_MAGIC=s.WORD("HGRWS002"))
 rows={}
 for role,minimum,response,expected,slot in [
  ("params",128,"HPRPRS01","34fbbf03ac7b7e37a2195c1ff8210538e59be58b69865d18bc6c59673d7bedca",111),
  ("diagnostic",64,"HPRPDR01","9303834934e5f21489af3d05128b26bcd66f61b61e8293f203242d72198ee301",112)]:
  prior=(r/"native"/("process_public_"+role+".hepta")).read_bytes();assert s.SHA(prior)==expected
  names=json.loads((r/"native"/("process_public_"+role+"_composition.json")).read_bytes())["aliases"]
  roots=dict(qualified="f0",get=names["get"],put=names["put"])
  raw,aliases,proof=s.compile_new(api,prior,roots,adapter,{**constants,"MINIMUM":minimum,"RESPONSE":s.WORD(response)},"runtime_process_public_"+role+"_callable")
  proof.update(schema="hepta.runtime.process-public-callable.author.v1",aliases=aliases,original=s.identity(prior),
   complete_qualified_graph_import=True,wrapper_source=s.identity(adapter.encode()),public_slot=slot,
   growth="raw0xffffffd0; HGRWS002 32 bytes: kind1 workspace/kind2 output, exact required +16, reserved +24 zero",
   response_header_bytes=minimum,response_magic=response,diagnostic_payload_length_offset=16 if role=="diagnostic" else None,
   public_route_qualified=False)
  (out/("process_public_"+role+"_callable.hepta")).write_bytes(raw)
  (out/("process_public_"+role+"_callable_composition.json")).write_bytes(s.ENCODE(proof))
  rows[role]={k:proof[k] for k in ["source","functions","blocks","operations"]}
 print(json.dumps(rows),flush=True)
if __name__=="__main__":main()
