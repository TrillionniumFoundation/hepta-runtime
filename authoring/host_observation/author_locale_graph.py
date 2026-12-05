#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author the stateful GNU locale filename/successor graph and retain every prior path function."""
from pathlib import Path
import argparse,ast,copy,hashlib,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def outputs(runtime,hepta):
 r=runtime.resolve(strict=True);spec=importlib.util.spec_from_file_location("gnu_locale_graph_support",r/"authoring/public_publication_v1/source_support.py");s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s);api=s.tools(hepta)
 old=(r/"native/host_observation_locale_paths.hepta").read_bytes()
 assert s.identity(old)==dict(bytes=43295,sha256="1799084670af2248879b2a125319c538edb58e7dcc35568ad0196f1cd820d46f")
 aliases=json.loads((r/"native/host_observation_locale_paths_composition.json").read_bytes())["aliases"]
 roots={("prior_paths_entry"if k=="entry"else k):v for k,v in aliases.items()}
 text=(HERE/"locale_paths.pseudo").read_text();assert s.SHA(text.encode())=="e86ec09e5b89309ffc7cbf9d7b8b17d33958f0a9b2187887a32368c8ee9b7c77"
 pieces=[];derived={}
 class OwnedOffsets(ast.NodeTransformer):
  def visit_Call(self,node):
   node=self.generic_visit(node)
   if isinstance(node.func,ast.Name):
    if node.func.id=="normal_codeset":node.func.id="graph_normal_codeset"
    if node.func.id in("put","get")and isinstance(node.args[0],ast.Name)and node.args[0].id=="w"and isinstance(node.args[1],ast.Constant):node.args[1]=ast.Constant(value=node.args[1].value+512)
    if node.func.id=="equal"and isinstance(node.args[3],ast.Constant)and node.args[3].value==512:node.args[3]=ast.Call(func=ast.Name(id="get",ctx=ast.Load()),args=[ast.Name(id="w",ctx=ast.Load()),ast.Constant(value=32)],keywords=[])
   return node
  def visit_BinOp(self,node):
   node=self.generic_visit(node)
   if isinstance(node.op,ast.Sub)and isinstance(node.left,ast.Name)and node.left.id=="dest"and isinstance(node.right,ast.Constant)and node.right.value==512:node.right=ast.Call(func=ast.Name(id="get",ctx=ast.Load()),args=[ast.Name(id="w",ctx=ast.Load()),ast.Constant(value=32)],keywords=[])
   return node
  def visit_Assign(self,node):
   node=self.generic_visit(node)
   if isinstance(node.value,ast.Constant)and node.value.value==512:node.value=ast.Call(func=ast.Name(id="get",ctx=ast.Load()),args=[ast.Name(id="w",ctx=ast.Load()),ast.Constant(value=32)],keywords=[])
   return node
 for name in("explode","normal_codeset"):
  original=next(x for x in ast.parse(text).body if isinstance(x,ast.FunctionDef)and x.name==name)
  clone=copy.deepcopy(original);clone.name="graph_"+name;clone=OwnedOffsets().visit(clone);ast.fix_missing_locations(clone)
  pieces.append(ast.unparse(clone));derived[name]=dict(original_ast=ast.dump(original,include_attributes=False),derived_ast=ast.dump(clone,include_attributes=False),original_source=s.identity(ast.get_source_segment(text,original).encode()),changes=["owned metadata slots add512","normalization scratch and returned length use the same current arena base","helper aliases only"])
 pseudo=(HERE/"locale_graph.pseudo").read_text()+"\n\n"+"\n\n".join(pieces)+"\n"
 constants=dict(REQUEST=s.WORD("HGLGRQ01"),RESPONSE=s.WORD("HGLGRS01"),STATE=s.WORD("HGLGST01"),NODE=s.WORD("HGLGND01"),INVALID=0xffffffff,GROW_WORK=0xffffffef,GROW_OUTPUT=0xffffffee)
 raw,names,proof=s.compile_new(api,old,roots,pseudo,constants,"runtime_host_observation_gnu_locale_graph_v1")
 prior=api[3](old).as_dict();current=api[3](raw).as_dict();inverse={row["destination"]:name for name,row in proof["imports_inverse_ast_exact"].items()};assert len(inverse)==len(prior["functions"])==12
 recovered=[]
 for f in current["functions"]:
  if f["name"]not in inverse:continue
  back=copy.deepcopy(f);back["name"]=inverse[back["name"]]
  for block in back["blocks"]:
   for op in block["ops"]:
    if op["op"]=="call":op["attrs"]["function"]=inverse[op["attrs"]["function"]]
  recovered.append(back)
 recovered.sort(key=lambda f:int(f["name"][1:]));restored=dict(prior);restored["functions"]=recovered;assert restored==prior and api[4](restored).encode()==old
 proof.update(schema="hepta.runtime.gnu-locale-graph.author.v1",aliases=names,constants=constants,source_import=s.identity(old),whole_twelve_function_and_source_inverse=True,helper_derivations=derived,author=s.identity(Path(__file__).read_bytes()),pseudo=s.identity(pseudo.encode()),request="HGLGRQ01/64: version1, operation1 make + locale/argz/category or operation2 mark-decided/data or operation3 successor0 update",response="HGLGRS01/64 + complete sorted filename cache and successor indices",mutable_state="persistent owned workspace; cache persists across successful invocations; growth resumes current construction",original_source_commit="04e750e75b73957cf1c791535a3f4319534a52fc",original_malloc_success_domain=True,full_findlocale_alias_archive_charset_policy_qualified=False)
 return {"host_observation_locale_graph.hepta":raw,"host_observation_locale_graph_composition.json":s.ENCODE(proof)},proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime,a.hepta);a.output.mkdir(parents=True,exist_ok=False)
 for name,raw in files.items():(a.output/name).write_bytes(raw)
 print(json.dumps({k:proof[k]for k in("source","functions","blocks","operations")}),flush=True)
if __name__=="__main__":main()
