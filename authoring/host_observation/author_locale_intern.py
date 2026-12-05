#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Preserve the complete mapped reader and add exact GNU LC_CTYPE intern fields."""
from pathlib import Path
import argparse,copy,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def outputs(runtime,hepta):
 r=runtime.resolve(strict=True);sp=importlib.util.spec_from_file_location("locale_intern_source_support",r/"authoring/public_publication_v1/source_support.py");s=importlib.util.module_from_spec(sp);sp.loader.exec_module(s);api=s.tools(hepta)
 old=(r/"native/host_observation_locale_map_reader.hepta").read_bytes()
 assert s.identity(old)=={"bytes":92796,"sha256":"f0db16273cb28366adc70cf579757c64928933ecf80ccd51c58145a98317dbaf"}
 profile=json.loads((HERE/"locale_intern_profile.json").read_bytes());assert profile["count"]==86 and profile["word_indices"]==[13,17,18,19,30,51,52,53,54,55,56,57,58,59,60,61,66,68,70,71]
 aliases=json.loads((r/"native/host_observation_locale_map_reader_composition.json").read_bytes())["aliases"]
 roots={("prior_reader_entry"if k=="entry"else k):v for k,v in aliases.items()}
 predicate="def intern_word(index:u64) -> bool:\n    return "+" or ".join("index=="+str(i)for i in profile["word_indices"])+"\n"
 pseudo=(HERE/"locale_intern.pseudo").read_text()+"\n"+predicate
 constants={"INTERN_REQUEST":s.WORD("HLMVQ002"),"INTERN_RESPONSE":s.WORD("HLCIRS01"),"CTYPE_MAGIC":profile["magic"],"CTYPE_ITEMS":profile["count"],"INVALID":0xffffffff,"SHORT":0xfffffffe}
 raw,names,proof=s.compile_new(api,old,roots,pseudo,constants,"runtime_host_observation_locale_intern_v1")
 prior=api[3](old).as_dict();current=api[3](raw).as_dict();inverse={p["destination"]:k for k,p in proof["imports_inverse_ast_exact"].items()};assert len(inverse)==len(prior["functions"])==15
 restored=[]
 for f in current["functions"]:
  if f["name"]not in inverse:continue
  back=copy.deepcopy(f);back["name"]=inverse[back["name"]]
  for block in back["blocks"]:
   for op in block["ops"]:
    if op["op"]=="call":op["attrs"]["function"]=inverse[op["attrs"]["function"]]
  restored.append(back)
 restored.sort(key=lambda f:int(f["name"][1:]));back=dict(prior);back["functions"]=restored;assert back==prior and api[4](back).encode()==old
 proof.update(schema="hepta.runtime.host-locale-intern.author.v1",aliases=names,constants=constants,source_import=s.identity(old),whole_fifteen_function_and_source_inverse=True,profile=s.identity((HERE/"locale_intern_profile.json").read_bytes()),author=s.identity(Path(__file__).read_bytes()),pseudo=s.identity(pseudo.encode()),request="HLMVQ002/64: version1,kind3,offset,logical datasize,zero,zero,zero",response="HLMVRS01 raw64; payload HLCIRS01/96 plus complete type/normalized-value pairs",original_HLMVQ001_domain_unchanged=True,complete_LC_CTYPE_word_types_and_private_cache=True,unsafe_original_read_beyond_supplied_mapping_is_separate_status2=True,full_filesystem_locale_policy_qualified=False,whole_startup_qualified=False)
 return {"host_observation_locale_intern.hepta":raw,"host_observation_locale_intern_composition.json":s.ENCODE(proof)},proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime,a.hepta);a.output.mkdir(parents=True,exist_ok=False)
 for name,raw in files.items():(a.output/name).write_bytes(raw)
 print(json.dumps({k:proof[k]for k in("source","functions","blocks","operations")}),flush=True)
if __name__=="__main__":main()
