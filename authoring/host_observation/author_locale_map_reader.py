#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive a private mapped-file reader; retain every whole original locale function."""
from pathlib import Path
import argparse,ast,copy,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def outputs(runtime,hepta):
 r=runtime.resolve(strict=True);path=r/"authoring/public_publication_v1/source_support.py";spec=importlib.util.spec_from_file_location("locale_map_reader_support",path);s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)
 old=(r/"native/host_observation_locale_data.hepta").read_bytes();assert s.identity(old)=={"bytes":54318,"sha256":"35759bfec84df6b7cb7a893b1c740389563f07a99f479257acbf2a72b8b50145"}
 aliases=json.loads((r/"native/host_observation_locale_data_composition.json").read_bytes())["aliases"];roots={("prior_entry"if key=="entry"else key):value for key,value in aliases.items()}
 original=(HERE/"locale_data.pseudo").read_text();nodes={n.name:n for n in ast.parse(original).body if isinstance(n,ast.FunctionDef)}
 archive=ast.get_source_segment(original,nodes["archive"]);normal=ast.get_source_segment(original,nodes["normalize"])
 archive_pairs=[
  ("def archive(","def mapped_archive("),
  ("    if valid_name(s,name,n)==False:\n        return 1\n    normal=normalize(s,w,name,n)","    normal=mapped_normalize(w,name,n,get(w,80))"),
  ("byte(w,512+i)","byte(w,get(w,80)+i)")]
 added_archive=archive
 for before,after in archive_pairs:
  assert before in added_archive and after not in added_archive
  added_archive=added_archive.replace(before,after)
 restored=added_archive
 for before,after in reversed(archive_pairs):restored=restored.replace(after,before)
 assert restored==archive
 normal_pairs=[
  ("def normalize(s:readbuf,w:mutbuf,at:u64,n:u64)","def mapped_normalize(w:mutbuf,at:u64,n:u64,base:u64)"),
  ("copy_range(w,s,512,at,n)","mapped_copy(w,base,at,n)"),
  ("copy_range(w,s,512,at,dot+1)","mapped_copy(w,base,at,dot+1)"),
  ("copy_range(w,s,512+out,at+end,n-end)","mapped_copy(w,base+out,at+end,n-end)"),
  ("byte(s,","byte(w,"),
  ("store(w,512+out,","store(w,base+out,"),
  ("store(w,513+out,","store(w,base+1+out,"),
  ("store(w,514+out,","store(w,base+2+out,")]
 added_normal=normal
 for before,after in normal_pairs:
  assert before in added_normal and after not in added_normal
  added_normal=added_normal.replace(before,after)
 restored=added_normal
 for before,after in reversed(normal_pairs):restored=restored.replace(after,before)
 assert restored==normal
 pseudo=(HERE/"locale_map_reader.pseudo").read_text()+"\n"+added_archive+"\n\n"+added_normal+"\n"
 api=s.tools(hepta);raw,names,proof=s.compile_new(api,old,roots,pseudo,{"REQUEST":s.WORD("HLMVQ001"),"RESPONSE":s.WORD("HLMVRS01"),"INVALID":0xffffffff,"SHORT":0xfffffffe},"runtime_host_observation_locale_map_reader")
 previous=api[3](old).as_dict();current=api[3](raw).as_dict();inverse={row["destination"]:name for name,row in proof["imports_inverse_ast_exact"].items()};assert len(inverse)==len(previous["functions"])==10
 restored=[]
 for function in current["functions"]:
  if function["name"]not in inverse:continue
  f=copy.deepcopy(function);f["name"]=inverse[f["name"]]
  for block in f["blocks"]:
   for op in block["ops"]:
    if op["op"]=="call":op["attrs"]["function"]=inverse[op["attrs"]["function"]]
  restored.append(f)
 restored.sort(key=lambda f:int(f["name"][1:]));doc=dict(previous);doc["functions"]=restored;assert doc==previous and api[4](doc).encode()==old
 proof.update(schema="hepta.runtime.host-locale-mapped-reader.author.v1",aliases=names,author=s.identity(Path(__file__).read_bytes()),pseudo=s.identity(pseudo.encode()),whole_predecessor_inverse={**s.identity(old),"functions":10,"complete_bytes":True},whole_archive_clone_inverse=s.identity(archive.encode()),whole_normalize_clone_inverse=s.identity(normal.encode()),new_private_entry_domain=True,mapping_control={"workspace_length_word":4088,"workspace_control_offset":4096,"magic":"HLMVQ001","bytes":64,"kind_offset":16,"span_offset":24,"span_extent_offset":32,"name_length_offset":40,"name_bytes_offset":64,"normalization_scratch_after_complete_name":True},response={"magic":"HLMVRS01","header":64,"raw_return":64,"payload_length_offset":16},initial_locale_name_validation_owned_by_caller=True,filesystem_effects_and_full_startup_qualified=False)
 return {"host_observation_locale_map_reader.hepta":raw,"host_observation_locale_map_reader_composition.json":s.ENCODE(proof)},proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for key in("runtime","hepta","output"):p.add_argument("--"+key,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime,a.hepta);a.output.mkdir(parents=True,exist_ok=False)
 for name,raw in files.items():(a.output/name).write_bytes(raw)
 print(json.dumps({k:proof[k]for k in("source","functions","blocks","operations")}),flush=True)
if __name__=="__main__":main()
