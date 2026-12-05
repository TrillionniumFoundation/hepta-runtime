#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author GNU find/remove policy with the complete retained filename graph."""
from pathlib import Path
import argparse,copy,hashlib,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def outputs(runtime,hepta):
 r=runtime.resolve(strict=True);spec=importlib.util.spec_from_file_location("gnu_find_support",r/"authoring/public_publication_v1/source_support.py");s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s);api=s.tools(hepta)
 old=(r/"native/host_observation_locale_graph.hepta").read_bytes();assert s.identity(old)==dict(bytes=122221,sha256="00899ed20f7a5727a3ca661625c6fb548563f7a52d6b5ef88b8bf89e54267559")
 aliases=json.loads((r/"native/host_observation_locale_graph_composition.json").read_bytes())["aliases"];roots={("prior_graph_entry"if k=="entry"else k):v for k,v in aliases.items()}
 text=(HERE/"locale_find.pseudo").read_text()
 words=dict(GRAPH_REQUEST="HGLGRQ01",GRAPH_RESPONSE="HGLGRS01",GRAPH_STATE="HGLGST01",GRAPH_SNAPSHOT="HGLGSQ01",FIND_REQUEST="HGFIRQ01",FIND_RESPONSE="HGFIRS01",FIND_STATE="HGFIST01",FIND_ACTION="HGFIA001",FIND_SNAPSHOT="HGFISQ01",DATA_SNAPSHOT_RESPONSE="HGFDSP01",DATA_RESPONSE="HGFDRS01",ALIAS_REQUEST="HGFARQ01",ALIAS_RESPONSE="HGFARS01",ARCHIVE_REQUEST="HGFVRQ01",LOAD_REQUEST="HGFLRQ01",COMPARE_REQUEST="HGFCRQ01",COMPARE_RESPONSE="HGFCRS01",UNLOAD_REQUEST="HGFURQ01",UNLOAD_RESPONSE="HGFURS01",CATEGORY_CTYPE="LC_CTYPE",TRANSLIT="TRANSLIT")
 constants={name:s.WORD(value)for name,value in words.items()};constants.update(INVALID=0xffffffff,GROW_WORK=0xffffffef,GROW_OUTPUT=0xffffffee,MORE=0xfffffff0,C_CODESET_0=int.from_bytes(b"ANSI_X3.","little"),C_CODESET_1=int.from_bytes(b"4-1968\0\0","little"),DEFAULT_PATH_0=int.from_bytes(b"/usr/lib","little"),DEFAULT_PATH_1=int.from_bytes(b"/locale\0","little"))
 raw,names,proof=s.compile_new(api,old,roots,text,constants,"runtime_host_observation_gnu_locale_find_v1")
 prior=api[3](old).as_dict();current=api[3](raw).as_dict();inverse={row["destination"]:name for name,row in proof["imports_inverse_ast_exact"].items()};assert len(inverse)==len(prior["functions"])==27
 recovered=[]
 for f in current["functions"]:
  if f["name"]not in inverse:continue
  back=copy.deepcopy(f);back["name"]=inverse[back["name"]]
  for block in back["blocks"]:
   for op in block["ops"]:
    if op["op"]=="call":op["attrs"]["function"]=inverse[op["attrs"]["function"]]
  recovered.append(back)
 recovered.sort(key=lambda f:int(f["name"][1:]));restored=dict(prior);restored["functions"]=recovered;assert restored==prior and api[4](restored).encode()==old
 proof.update(schema="hepta.runtime.gnu-locale-find.author.v1",aliases=names,constants=constants,source_import=s.identity(old),whole_twenty_seven_function_and_source_inverse=True,author=s.identity(Path(__file__).read_bytes()),pseudo=s.identity(text.encode()),original_source_commit="04e750e75b73957cf1c791535a3f4319534a52fc",category="LC_CTYPE",default_locale_path="/usr/lib/locale",private_request="HGFIRQ01/128 version1 find/remove; original graph requests retained; HGLGSQ01/HGFISQ01 snapshots",children={1:"retained persistent graph",2:"locale load",3:"alias",4:"archive",5:"gconv compare",6:"unload"},child_action="HGFIA001/128 at workspace256; monotonically increasing sequence; complete immutable request, retained response across capacity retry",original_allocation_success_domain=True,actual_filesystem_alias_archive_charset_qualified=False)
 return {"host_observation_locale_find.hepta":raw,"host_observation_locale_find_composition.json":s.ENCODE(proof)},proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime,a.hepta);a.output.mkdir(parents=True,exist_ok=False)
 for name,raw in files.items():(a.output/name).write_bytes(raw)
 print(json.dumps({k:proof[k]for k in("source","functions","blocks","operations")}),flush=True)
if __name__=="__main__":main()
