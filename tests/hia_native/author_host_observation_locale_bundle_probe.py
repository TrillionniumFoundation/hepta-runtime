#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Add six locale roles to the complete original qualification-only HIA parent."""
from pathlib import Path
import argparse,copy,hashlib,importlib.util,json,sys
sys.dont_write_bytecode=True
def load(path,name):
 spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
def outputs(runtime,hepta):
 r=runtime.resolve(strict=True);support=load(r/"authoring/public_publication_v1/source_support.py","locale_probe_support")
 before=(r/"tests/hia_native/host_observation_bundle_probe.pseudo").read_text()
 assert support.SHA(before.encode())=="c830128af903271e2b6edd9a7b6c6613698df54c723755e2c77c58928b14e22b"
 parent_path=r/"tests/hia_native/author_host_observation_bundle_probe.py"
 assert support.SHA(parent_path.read_bytes())=="ee5e94429e08a21c45a595bae864da5a540f2c9724c9bcfb0053063a8ba7f74e"
 files,prior=load(parent_path,"original_bundle_probe_author").outputs(r,hepta);old=files["bundle_probe.hepta"]
 needle="load(s,16)>6";assert before.count(needle)==1
 pseudo=before.replace(needle,"load(s,16)>12");assert pseudo.replace("load(s,16)>12",needle)==before
 entry=pseudo[:pseudo.index("\ndef retry(")]
 api=support.tools(hepta)
 raw,names,proof=support.compile_delta(api,old,prior["aliases"],entry,
  {"REQUEST":support.WORD("HOBLPQ01"),"RESPONSE":support.WORD("HOBLRS01"),"WORK":support.WORD("HOBLPW01"),"ACTION":support.WORD("HJAUA001"),
   "MAX":18446744073709551615,"INVALID":0xffffffff,"GROW_WORK":0xffffffef,"GROW_OUTPUT":0xffffffee,"EFFECT":0xfffffff0},"runtime_host_observation_locale_bundle_probe")
 olddoc=api[3](old).as_dict();newdoc=api[3](raw).as_dict();restored=copy.deepcopy(newdoc);restored["module"]=olddoc["module"];changes=[]
 for fi,(a,b) in enumerate(zip(olddoc["functions"],restored["functions"],strict=True)):
  for bi,(ba,bb) in enumerate(zip(a["blocks"],b["blocks"],strict=True)):
   for oi,(oa,ob) in enumerate(zip(ba["ops"],bb["ops"],strict=True)):
    if oa!=ob:
     assert oa["op"]==ob["op"]=="const" and oa["attrs"]["value"]==6 and ob["attrs"]["value"]==12
     assert {k:v for k,v in oa.items() if k!="attrs"}=={k:v for k,v in ob.items() if k!="attrs"}
     bb["ops"][oi]=copy.deepcopy(oa);changes.append([fi,bi,oi])
 assert len(changes)==1 and restored==olddoc and api[4](restored).encode()==old
 proof.update(schema="hepta.runtime.host-observation-locale-bundle-probe.v1",aliases=names,qualification_only=True,
  predecessor=support.identity(old),whole_predecessor_inverse=True,changes=changes,author=support.identity(Path(__file__).read_bytes()))
 return {"locale_bundle_probe.hepta":raw,"locale_bundle_probe_composition.json":support.ENCODE(proof)},proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime,a.hepta);a.output.mkdir(parents=True,exist_ok=False)
 for n,raw in files.items():(a.output/n).write_bytes(raw)
 print(json.dumps({k:proof[k] for k in ("source","functions","blocks","operations")}))
if __name__=="__main__":main()
