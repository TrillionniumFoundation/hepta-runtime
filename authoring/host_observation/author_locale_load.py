#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author complete GNU LC_CTYPE load policy with the complete intern predecessor."""
from pathlib import Path
import argparse,ast,copy,hashlib,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def outputs(runtime,hepta):
 r=runtime.resolve(strict=True);sp=importlib.util.spec_from_file_location("locale_load_source_support",r/"authoring/public_publication_v1/source_support.py");s=importlib.util.module_from_spec(sp);sp.loader.exec_module(s);api=s.tools(hepta)
 old=(r/"native/host_observation_locale_intern.hepta").read_bytes();assert s.identity(old)=={"bytes":115128,"sha256":"012d9e2b83cf422d45a5e62eafd2477e466352cef12003200a68b8e267a890e2"}
 aliases=json.loads((r/"native/host_observation_locale_intern_composition.json").read_bytes())["aliases"];roots={("prior_intern_entry"if k=="entry"else k):v for k,v in aliases.items()}
 io=(HERE/"io.pseudo").read_text();intern=(HERE/"locale_intern.pseudo").read_text();data=(HERE/"locale_data.pseudo").read_text()
 assert s.SHA(io.encode())=="8e72cca30ca227958114b72def1efa2df5eb19b2b97041bdb81dc1f9321f9ba9"
 pieces=[];derivations={}
 for name in("acknowledged","issue"):
  node=next(n for n in ast.parse(io).body if isinstance(n,ast.FunctionDef)and n.name==name);part=ast.get_source_segment(io,node);pieces.append(part);derivations[name]=s.identity(part.encode())
 class MemoryClone(ast.NodeTransformer):
  def visit_Call(self,node):
   node=self.generic_visit(node)
   if isinstance(node.func,ast.Name):
    if node.func.id=="u32le":node.func.id="memory_u32le"
    elif node.func.id=="length"and len(node.args)==1 and isinstance(node.args[0],ast.Name)and node.args[0].id=="s":return ast.BinOp(left=ast.Name(id="at",ctx=ast.Load()),op=ast.Add(),right=ast.Name(id="n",ctx=ast.Load()))
    elif node.func.id=="store"and isinstance(node.args[0],ast.Name)and node.args[0].id=="o":node.args[1]=ast.BinOp(left=ast.Name(id="base",ctx=ast.Load()),op=ast.Add(),right=node.args[1])
   return node
 for name,destination,text in(("u32le","memory_u32le",data),("intern_classify","memory_classify",intern),("intern_cache","memory_cache",intern)):
  original=next(n for n in ast.parse(text).body if isinstance(n,ast.FunctionDef)and n.name==name);node=copy.deepcopy(original);node.name=destination;node.args.args[0].annotation=ast.Name(id="mutbuf",ctx=ast.Load())
  if name=="intern_cache":node.args.args.append(ast.arg(arg="base",annotation=ast.Name(id="u64",ctx=ast.Load())))
  node=MemoryClone().visit(node);ast.fix_missing_locations(node);pieces.append(ast.unparse(node));derivations[destination]={"original":s.identity(ast.get_source_segment(text,original).encode()),"complete_original_ast":ast.dump(original,include_attributes=False),"derived_ast":ast.dump(node,include_attributes=False),"changes":["first buffer becomes mutable-owned read view","word helper alias","classified available bytes use exact allocated logical length","cache output offsets add explicit output base"]}
 profile=json.loads((HERE/"locale_intern_profile.json").read_bytes())
 constants={"REQUEST":s.WORD("HLODRQ01"),"WORK":s.WORD("HLODW001"),"RESPONSE":s.WORD("HOBLRS01"),"LOAD_RESPONSE":s.WORD("HLODRS01"),"MAP_REQUEST":s.WORD("HLMVQ001"),"MAP_RESPONSE":s.WORD("HLMVRS01"),"INTERN_REQUEST":s.WORD("HLMVQ002"),"INTERN_RESPONSE":s.WORD("HLCIRS01"),"SYS_PREFIX":s.WORD("/SYS_LC_"),"CTYPE_MAGIC":profile["magic"],"CTYPE_ITEMS":86,"ACTION":s.WORD("HJAUA001"),"INVALID":0xffffffff,"GROW_WORK":0xffffffef,"GROW_OUTPUT":0xffffffee,"EFFECT":0xfffffff0}
 pseudo=(HERE/"locale_load.pseudo").read_text()+"\n\n"+"\n\n".join(pieces)+"\n"
 raw,names,proof=s.compile_new(api,old,roots,pseudo,constants,"runtime_host_observation_locale_load_v1")
 prior=api[3](old).as_dict();current=api[3](raw).as_dict();inverse={p["destination"]:k for k,p in proof["imports_inverse_ast_exact"].items()};assert len(inverse)==len(prior["functions"])==19
 restored=[]
 for f in current["functions"]:
  if f["name"]not in inverse:continue
  back=copy.deepcopy(f);back["name"]=inverse[back["name"]]
  for block in back["blocks"]:
   for op in block["ops"]:
    if op["op"]=="call":op["attrs"]["function"]=inverse[op["attrs"]["function"]]
  restored.append(back)
 restored.sort(key=lambda f:int(f["name"][1:]));back=dict(prior);back["functions"]=restored;assert back==prior and api[4](back).encode()==old
 proof.update(schema="hepta.runtime.host-locale-load.author.v1",aliases=names,constants=constants,source_import=s.identity(old),whole_nineteen_function_and_source_inverse=True,helper_derivations=derivations,author=s.identity(Path(__file__).read_bytes()),pseudo=s.identity(pseudo.encode()),request="HLODRQ01/64: version1,path_length,initial_errno,initial_decided,zero,zero,zero + exact filename bytes",response="HOBLRS01/32 + HLODRS01/96 + complete HLMVRS01 intern metadata",effects=[4,5,11,14,43,44],mmap_fallback_only_ENOSYS=True,open_read_EINTR_not_retried=True,close_nostatus_errno_preserved=True,original_source_sha256="d870b2d7064be7813f88faac4996ede36ebc6ebf12c564d4f8d9818d74a110af",platform="linux-x86_64",successful_mapping_owned_until_context_destroy=True,original_unsafe_C_reads_separate_status2=True,full_findlocale_alias_archive_charset_policy_qualified=False)
 return {"host_observation_locale_load.hepta":raw,"host_observation_locale_load_composition.json":s.ENCODE(proof)},proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in("runtime","hepta","output"):p.add_argument("--"+name,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime,a.hepta);a.output.mkdir(parents=True,exist_ok=False)
 for name,raw in files.items():(a.output/name).write_bytes(raw)
 print(json.dumps({k:proof[k]for k in("source","functions","blocks","operations")}),flush=True)
if __name__=="__main__":main()
