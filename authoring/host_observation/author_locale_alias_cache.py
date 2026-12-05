#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author full GNU alias cache/read policy while retaining the complete file parser."""
from pathlib import Path
import argparse,ast,copy,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def outputs(runtime,hepta):
 r=runtime.resolve(strict=True);sp=importlib.util.spec_from_file_location("alias_cache_source_support",r/"authoring/public_publication_v1/source_support.py");s=importlib.util.module_from_spec(sp);sp.loader.exec_module(s);api=s.tools(hepta)
 old=(r/"native/host_observation_locale_alias.hepta").read_bytes();assert s.identity(old)=={"bytes":28700,"sha256":"cd63fb7e0130b000b410279d81c1d05c593fd3c3c27c64295a8e5cf569da9dba"}
 aliases=json.loads((r/"native/host_observation_locale_alias_composition.json").read_bytes())["aliases"];roots={("prior_alias_entry"if k=="entry"else k):v for k,v in aliases.items()}
 io=(HERE/"io.pseudo").read_text();assert s.SHA(io.encode())=="8e72cca30ca227958114b72def1efa2df5eb19b2b97041bdb81dc1f9321f9ba9"
 pieces=[];helpers={}
 for name in("issue","acknowledged"):
  node=next(n for n in ast.parse(io).body if isinstance(n,ast.FunctionDef)and n.name==name);part=ast.get_source_segment(io,node);pieces.append(part);helpers[name]=s.identity(part.encode())
 text=(HERE/"locale_alias_cache.pseudo").read_text()+"\n\n"+"\n\n".join(pieces)+"\n"
 constants={name:s.WORD(value)for name,value in dict(OLD_REQUEST="HLOCAQ01",REQUEST="HGLARQ01",WORK="HGLAST01",RESPONSE="HOBLRS01",ALIAS_RESPONSE="HGFARS01",SNAPSHOT_RESPONSE="HGLASP01",ACTION="HJAUA001").items()}
 constants.update(INVALID=0xffffffff,GROW_WORK=0xffffffef,GROW_OUTPUT=0xffffffee,EFFECT=0xfffffff0,ALIASFILE_0=int.from_bytes(b"/locale.","little"),ALIASFILE_1=int.from_bytes(b"alias\0\0\0","little"))
 raw,names,proof=s.compile_new(api,old,roots,text,constants,"runtime_host_observation_gnu_locale_alias_cache_v1")
 prior=api[3](old).as_dict();current=api[3](raw).as_dict();inverse={row["destination"]:name for name,row in proof["imports_inverse_ast_exact"].items()};assert len(inverse)==len(prior["functions"])==10
 recovered=[]
 for f in current["functions"]:
  if f["name"]not in inverse:continue
  back=copy.deepcopy(f);back["name"]=inverse[back["name"]]
  for block in back["blocks"]:
   for op in block["ops"]:
    if op["op"]=="call":op["attrs"]["function"]=inverse[op["attrs"]["function"]]
  recovered.append(back)
 recovered.sort(key=lambda f:int(f["name"][1:]));restored=dict(prior);restored["functions"]=recovered;assert restored==prior and api[4](restored).encode()==old
 proof.update(schema="hepta.runtime.gnu-alias-cache.author.v1",aliases=names,constants=constants,source_import=s.identity(old),whole_original_parser_source_inverse=True,original_functions=len(prior["functions"]),author=s.identity(Path(__file__).read_bytes()),pseudo=s.identity(text.encode()),whole_retained_effect_helpers=helpers,original_source_commit="04e750e75b73957cf1c791535a3f4319534a52fc",current_isspace_bitmap_explicit=True,comparison_locale="C",request="HGLARQ01/64 + immutable path + lookup name + exact32 current isspace bitmap; op1 query/op2 whole snapshot",response="HOBLRS01/32 + complete HGFARS01/32 or HGLASP01/48 snapshot",effects=[4,5,11,14,46],persistent_original_path_cursor_and_sorted_map=True,whole_allocation_success_domain=True,unrelated_stdout_FILE_flush_not_claimed=True,complete_find_archive_gconv_public_qualified=False)
 return {"host_observation_locale_alias_cache.hepta":raw,"host_observation_locale_alias_cache_composition.json":s.ENCODE(proof)},proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in("runtime","hepta","output"):p.add_argument("--"+name,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime,a.hepta);a.output.mkdir(parents=True,exist_ok=False)
 for name,raw in files.items():(a.output/name).write_bytes(raw)
 print(json.dumps({k:proof[k]for k in("source","functions","blocks","operations")}),flush=True)
if __name__=="__main__":main()
