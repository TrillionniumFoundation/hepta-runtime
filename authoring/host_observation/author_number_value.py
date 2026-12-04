#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author native sensor binary64 conversion and scaling with complete retained HIA inverses."""
from pathlib import Path
import argparse,copy,hashlib,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def outputs(runtime,hepta):
 r=runtime.resolve(strict=True)
 spec=importlib.util.spec_from_file_location("host_observation_value_support",r/"authoring/public_publication_v1/source_support.py")
 support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support);api=support.tools(hepta)
 Builder,compact,total_functions,assemble,render=api
 constants={"REQUEST":support.WORD("HOBVRQ01"),"LEXEME":support.WORD("HOBNRS01"),"RESPONSE":support.WORD("HOBVRS01"),
  "INFINITY_TEXT":support.WORD("Infinity"),"INVALID":0xffffffff,"SHORT":0xfffffffe,"FAULT":0xfffffffc}
 nodes=support.parsed_nodes((HERE/"number_value.pseudo").read_text(),constants)
 names={n.name:"f"+str(i) for i,n in enumerate(nodes)}
 signatures={n.name:([a.annotation.id for a in n.args.args],n.returns.id) for n in nodes}
 specs=[
  ("native/binary_call_plan.hepta",{"load":"f1","get":"f2","put":"f3"}),
  ("native/serde_json.hepta",{"parse_decimal":"f4","format_bits":"f16"}),
  ("native/finite_binary64.hepta",{"binary_divide":"f14"})]
 imports=[];proofs=[]
 for relative,roots in specs:
  raw=(r/relative).read_bytes();doc=assemble(raw).as_dict();original={f["name"]:f for f in doc["functions"]};old=copy.deepcopy(original)
  changes=[]
  if relative=="native/serde_json.hepta":
   replacements={8388608:536870912,33554432:2147483648,67108864:4294967296,67109172:4294967604,67108540:4294966972}
   found=set()
   for b in old["f4"]["blocks"]:
    for index,op in enumerate(b["ops"]):
     if op["op"]=="const" and op["attrs"]["value"] in replacements:
      before=op["attrs"]["value"];after=replacements[before];op["attrs"]["value"]=after
      changes.append({"function":"f4","block":b["id"],"operation":index,"before":before,"after":after});found.add(before)
   assert found==set(replacements)
   restored=copy.deepcopy(old)
   for row in changes:next(b for b in restored["f4"]["blocks"] if b["id"]==row["block"])["ops"][row["operation"]]["attrs"]["value"]=row["before"]
   assert restored==original
   restored_doc=copy.deepcopy(doc);restored_doc["functions"]=[restored[f["name"]] for f in doc["functions"]]
   assert render(restored_doc).encode()==raw
  closure=set();queue=list(roots.values())
  while queue:
   n=queue.pop()
   if n in closure:continue
   closure.add(n);queue += [op["attrs"]["function"] for b in old[n]["blocks"] for op in b["ops"] if op["op"]=="call"]
  ordered=sorted(closure,key=lambda n:int(n[1:]));mapping={n:"f"+str(len(nodes)+len(imports)+i) for i,n in enumerate(ordered)};inverse={v:k for k,v in mapping.items()}
  for alias,n in roots.items():assert alias not in names;names[alias]=mapping[n];signatures[alias]=support.signature(old[n])
  rows={}
  for n in ordered:
   f=copy.deepcopy(old[n]);f["name"]=mapping[n]
   for b in f["blocks"]:
    for op in b["ops"]:
     if op["op"]=="call":op["attrs"]["function"]=mapping[op["attrs"]["function"]]
   restored=copy.deepcopy(f);restored["name"]=inverse[f["name"]]
   for b in restored["blocks"]:
    for op in b["ops"]:
     if op["op"]=="call":op["attrs"]["function"]=inverse[op["attrs"]["function"]]
   assert restored==old[n]
   rows[n]={"destination":mapping[n],"ast_sha256":support.SHA(support.CANON(restored))}
   imports.append(f)
  proofs.append({"path":relative,"source":support.identity(raw),"roots":roots,"inverse_ast_exact":rows,
   "new_private_batch_plan_domain_delta":changes,"complete_original_source_inverse":support.identity(raw)})
 total=total_functions(nodes);new=[]
 for n in nodes:
  b=Builder(n,names,signatures,total);b.statements(n.body);new.append({"name":names[n.name],"params":[b.param(p) for p in b.params],"returns":[b.returns],"effects":["read","write","trap"],"entry":"b0","blocks":b.blocks})
 document=compact({"schema":"hepta.hia.program.v8","module":"runtime_host_observation_number_value","functions":new+imports});document["functions"]=document["functions"][:len(new)]+imports
 raw,stats=support.checked_program(api,document)
 proof={"schema":"hepta.runtime.host-observation-number-value.author.v1","source":support.identity(raw),**stats,
  "aliases":names,"imports":proofs,"private_input_profile":"batch-plan.v1","original_sources_unchanged":True,
  "original_inspection":support.identity((r/"src/mcp/runtime/inspect.rs").read_bytes()),
  "hardware_network_public_qualified":False,"author":support.identity(Path(__file__).read_bytes()),
  "pseudo":support.identity((HERE/"number_value.pseudo").read_bytes())}
 return {"host_observation_number_value.hepta":raw,"host_observation_number_value_composition.json":support.ENCODE(proof)},proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime,a.hepta);a.output.mkdir(parents=True,exist_ok=False)
 for n,raw in files.items():(a.output/n).write_bytes(raw)
 print(json.dumps({k:proof[k] for k in ("source","functions","blocks","operations")},sort_keys=True))
if __name__=="__main__":main()
