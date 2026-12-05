#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Add all GNU archive categories while retaining the complete nineteen-function reader."""
from pathlib import Path
import argparse,copy,hashlib,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def outputs(runtime,hepta):
 r=runtime.resolve(strict=True);sp=importlib.util.spec_from_file_location("all_intern_source_support",r/"authoring/public_publication_v1/source_support.py");s=importlib.util.module_from_spec(sp);sp.loader.exec_module(s);api=s.tools(hepta)
 old=(r/"native/host_observation_locale_intern.hepta").read_bytes();assert s.identity(old)==dict(bytes=115128,sha256="012d9e2b83cf422d45a5e62eafd2477e466352cef12003200a68b8e267a890e2")
 rawprofile=(HERE/"locale_all_intern_profile.json").read_bytes();assert s.identity(rawprofile)==dict(bytes=1961,sha256="b1f3e0ef6b2774b7682a50dc08d4807a8e1db641875bbfc0a1951803d45292d4")
 profile=json.loads(rawprofile);rows=profile["categories"];assert[row["category"]for row in rows]==[0,1,2,3,4,5,7,8,9,10,11,12]
 aliases=json.loads((r/"native/host_observation_locale_intern_composition.json").read_bytes())["aliases"];roots={("prior_intern_entry"if k=="entry"else k):v for k,v in aliases.items()}
 counts="def category_items(category:u64) -> u64:\n"
 words="def category_word(category:u64,index:u64) -> bool:\n"
 for row in rows:
  c=row["category"];n=row["count"];assert row["magic"]==(0x20090720^c)
  counts+="    if category=="+str(c)+":\n        return "+str(n)+"\n"
  words+="    if category=="+str(c)+":\n"
  if c==0:words+="        return intern_word(index)\n"
  else:
   terms=["index=="+str(i)for i in row["word_indices"]]
   words+="        return "+(" or ".join(terms)if terms else"False")+"\n"
 counts+="    return 0\n";words+="    return False\n"
 text=(HERE/"locale_all_intern.pseudo").read_text()+"\n"+counts+"\n"+words
 constants=dict(ALL_REQUEST=s.WORD("HLMVQ003"),ALL_RESPONSE=s.WORD("HLAIRS01"),INVALID=0xffffffff,SHORT=0xfffffffe)
 raw,names,proof=s.compile_new(api,old,roots,text,constants,"runtime_host_observation_locale_all_intern_v1")
 prior=api[3](old).as_dict();current=api[3](raw).as_dict();inverse={row["destination"]:name for name,row in proof["imports_inverse_ast_exact"].items()};assert len(inverse)==len(prior["functions"])==19
 recovered=[]
 for f in current["functions"]:
  if f["name"]not in inverse:continue
  back=copy.deepcopy(f);back["name"]=inverse[back["name"]]
  for block in back["blocks"]:
   for op in block["ops"]:
    if op["op"]=="call":op["attrs"]["function"]=inverse[op["attrs"]["function"]]
  recovered.append(back)
 recovered.sort(key=lambda f:int(f["name"][1:]));restored=dict(prior);restored["functions"]=recovered;assert restored==prior and api[4](restored).encode()==old
 proof.update(schema="hepta.runtime.gnu-locale-all-category.author.v1",aliases=names,constants=constants,source_import=s.identity(old),profile=s.identity(rawprofile),whole_nineteen_function_source_inverse=True,author=s.identity(Path(__file__).read_bytes()),pseudo=s.identity(text.encode()),request="HLMVQ003/64: version1,kind4,offset,logical extent,category,zero,zero",response="HLMVRS01 raw64; HLAIRS01/96 plus complete type/value pairs; category@120",categories=[row["category"]for row in rows],all_original_HLMVQ001_and_HLMVQ002_domains_unchanged=True,unsafe_original_mapping_reads_are_distinct_status2=True,allocation_success_domain=True,actual_archive_loader_qualified=False,full_startup_qualified=False)
 return{"host_observation_locale_all_intern.hepta":raw,"host_observation_locale_all_intern_composition.json":s.ENCODE(proof)},proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime,a.hepta);a.output.mkdir(parents=True,exist_ok=False)
 for name,raw in files.items():(a.output/name).write_bytes(raw)
 print(json.dumps({k:proof[k]for k in("source","functions","blocks","operations")}),flush=True)
if __name__=="__main__":main()
