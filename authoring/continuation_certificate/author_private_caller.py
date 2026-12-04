#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Retain the exact owned Bellman lifecycle while selecting certificate work."""
import argparse,ast,importlib.util,json,sys
from pathlib import Path
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve();out=a.output.absolute();out.mkdir(parents=True,exist_ok=True)
 spec=importlib.util.spec_from_file_location("certificate_caller_support",r/"authoring/public_publication_v1/source_support.py");s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s);api=s.tools(a.hepta)
 old=(r/"runtime_support/bellman_port/source/native/bellman_call.hepta").read_bytes();assert s.SHA(old)=="60fd0e797f20fb083de3d7d85c85750f5978284adf7eea5b04334c0bbb77c387"
 names=json.loads((r/"tests/hia_native/bellman_call_ci/source/native/bellman_call.names.json").read_bytes())
 source=(r/"tests/hia_native/bellman_call_ci/caller.pseudo").read_text();node=next(n for n in ast.parse(source).body if isinstance(n,ast.FunctionDef) and n.name=="after_submit")
 adapt=ast.unparse(node);assert adapt.count("final_literal(o, w, 2)")==1;adapt=adapt.replace("final_literal(o, w, 2)","certificate_capacity(o, w)")
 text="native certificate capacity exhausted; no work admitted".encode();literal="def certificate_capacity_text(w:mutbuf,at:u64) -> u64:\n"
 for i,value in enumerate(text):literal+="    store(w,at+"+str(i)+","+str(value)+")\n"
 literal+="    return 0\n"
 constants=dict(INVALID=0xffffffff,RESOURCE=0xfffffffc,PHASE=8,BODY_RESULT=s.WORD("HBWKBOD1"),CERT_RESULT=s.WORD("HWCORS01"),CAPACITY_TEXT_BYTES=len(text))
 delta=(HERE/"private_caller.pseudo").read_text()+"\n"+adapt+"\n"+literal
 raw,aliases,proof=s.compile_delta(api,old,names,delta,constants,"runtime_continuation_certificate_private_caller")
 proof.update(schema="hepta.runtime.continuation-certificate-private-caller.author.v1",aliases=aliases,original=s.identity(old),typed_before_this_owner=True,child_selectors=[2],worker_permits_and_lifetime_retained=True)
 (out/"continuation_certificate_private_caller.hepta").write_bytes(raw);(out/"continuation_certificate_private_caller_composition.json").write_bytes(s.ENCODE(proof))
 # Native engine uses the original explicit growth adapter around both pure typed owners.
 adapter=(r/"tests/hia_native/bellman_call_ci/adapter.pseudo").read_text()+"\ndef wide(value:u32) -> u64:\n    return value\n"
 base=dict(INVALID=0xffffffff,CAPACITY=0xfffffffe,GROW=0xffffffd0,GROW_MAGIC=s.WORD("HGRWS002"))
 for role,minimum,response in (("params",128,"HCTPRS01"),("diagnostic",64,"HCTPDR01")):
  prior=(out/("continuation_certificate_public_"+role+".hepta")).read_bytes()
  prior_names=json.loads((out/("continuation_certificate_public_"+role+"_composition.json")).read_bytes())["aliases"]
  roots=dict(qualified="f0",get=prior_names["get"],put=prior_names["put"])
  wrapped,nmap,rel=s.compile_new(api,prior,roots,adapter,{**base,"MINIMUM":minimum,"RESPONSE":s.WORD(response)},"runtime_continuation_certificate_public_"+role+"_callable")
  rel.update(schema="hepta.runtime.continuation-certificate-callable.author.v1",aliases=nmap,original=s.identity(prior),complete_qualified_graph_import=True)
  (out/("continuation_certificate_public_"+role+"_callable.hepta")).write_bytes(wrapped);(out/("continuation_certificate_public_"+role+"_callable_composition.json")).write_bytes(s.ENCODE(rel))
  print(role,json.dumps({k:rel[k] for k in ("source","functions","blocks","operations")}),flush=True)
 print("caller",json.dumps({k:proof[k] for k in ("source","functions","blocks","operations")}),flush=True)
if __name__=="__main__":main()
