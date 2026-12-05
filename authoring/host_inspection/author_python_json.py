#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compose a native Python JSON observation successor without changing the original parser or formatter."""
from pathlib import Path
import argparse,ast,copy,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def outputs(runtime,hepta):
 r=runtime.resolve(strict=True)
 spec=importlib.util.spec_from_file_location("host_python_json_support",r/"authoring/public_publication_v1/source_support.py");s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)
 api=s.tools(hepta);Builder,compact,total_functions,assemble,render=api
 parser_path=r/"tests/hia_native/bellman_params_ci/source/native/bellman_params.hepta";parser=parser_path.read_bytes();assert s.SHA(parser)=="e4f02f4bba338b1a77bb60319f39576471138bc5596280856c374fc3921d712e"
 names_path=parser_path.with_name("bellman_params.names.json");names_raw=names_path.read_bytes();assert s.SHA(names_raw)=="3de9b7c447dc66af58162000679031776f96039cf5188358f80335bd7e118de6";pn=json.loads(names_raw)
 original_author=parser_path.with_name("bellman_params.author.txt").read_bytes();assert s.SHA(original_author)=="a14be46ce74b6441430fb076bdf26c6ea529434bc37008d0966ec72d8cc59b78"
 source=original_author.decode();derived=[];derivation=[]
 for name in ("scan","value","decoded"):
  start=source.index("def "+name+"(");end=source.find("\ndef ",start+1);before=source[start:end if end>=0 else len(source)];after=before;changes=[]
  def edit(old,new):
   nonlocal after
   assert after.count(old)==1,(name,old);after=after.replace(old,new);changes.append([old,new])
  if name=="scan":
   edit("p = number_end(s, p)","p = py_number_end(s, p)")
   edit("if c == 116 or c == 110 or c == 102:\n                            p = p + choose(c == 102, 5, 4)","if c == 116 or c == 110 or c == 102 or c == 78 or c == 73:\n                            p = p + choose(c == 78, 3, choose(c == 73, 8, choose(c == 102, 5, 4)))")
  if name=="value":
   edit("    if kind == 7 or end == 0:\n",'''    if c == 78 and p + 3 <= length(s):
        if byte(s,p+1)==97 and byte(s,p+2)==78:
            kind=3
            end=p+3
    if c == 73 and p + 8 <= length(s):
        if read64(s,p)==INFINITY:
            kind=3
            end=p+8
    if c == 45 and p + 9 <= length(s):
        if read64(s,p+1)==INFINITY:
            kind=3
            end=p+9
    if kind == 7 or end == 0:
''')
  if name=="decoded":
   edit("if value > 65535 or (value >= 56320 and value <= 57343):","if value > 65535:")
   edit('''        if value >= 55296 and value <= 56319:
            if q + 6 > end:
                return 0
            if byte(s, q) != 92 or byte(s, q + 1) != 117:
                return 0
            low = hex4(s, q + 2, end)
            if low < 56320 or low > 57343:
                return 0
            value = 65536 + (value - 55296 << 10) + low - 56320
            q = q + 6
''','''        if value >= 55296 and value <= 56319 and q + 6 <= end:
            if byte(s,q)==92 and byte(s,q+1)==117:
                low=hex4(s,q+2,end)
                if low>=56320 and low<=57343:
                    value=65536+((value-55296)<<10)+low-56320
                    q=q+6
''')
   edit("if value < minimum or value > 1114111 or (value >= 55296 and value <= 57343):","if value < minimum or value > 1114111:")
  undo=after
  for old,new in reversed(changes):assert undo.count(new)==1;undo=undo.replace(new,old)
  assert undo==before
  node=ast.parse(after).body[0]
  class Rename(ast.NodeTransformer):
   def visit_FunctionDef(self,node):
    self.generic_visit(node);node.name="py_"+node.name;return node
   def visit_Call(self,node):
    self.generic_visit(node)
    if isinstance(node.func,ast.Name)and node.func.id in pn and node.func.id not in ("read64","get","put"):node.func.id=("py_"if node.func.id in ("value","decoded","key_order")else"json_")+node.func.id
    return node
  node=ast.fix_missing_locations(Rename().visit(node));derived.append(ast.unparse(node))
  derivation.append({"function":name,"complete_predecessor_function":s.identity(before.encode()),"explicit_edits":changes,"whole_pseudo_inverse_exact":True})
 constants={k:s.WORD(v)for k,v in dict(REQUEST="HPJSRQ01",RESPONSE="HPJSRS01",FLOAT_REQUEST="HPJFRQ01",FLOAT_RESPONSE="HPJFRS01",GROW_MAGIC="HGRWS002",INFINITY="Infinity").items()}
 constants.update(P=16384,META=8192,INVALID=0xffffffff,SHORT=0xfffffffe,RESOURCE=0xfffffffc,GROW=0xffffffd0,MAX=2**64-1)
 own=(HERE/"python_json.pseudo").read_text();pseudo=own+"\n\n"+"\n\n".join(derived)+"\n"
 nodes=s.parsed_nodes(pseudo,constants);names={n.name:"f"+str(i)for i,n in enumerate(nodes)};signatures={n.name:([a.annotation.id for a in n.args.args],n.returns.id)for n in nodes}
 value_raw=(r/"native/host_observation_number_value.hepta").read_bytes();assert s.SHA(value_raw)=="ca0a881f36fb66a3ac8e51ee8258ca3a124676146113f5398a518bea5398e17b";vm=json.loads((r/"native/host_observation_number_value_composition.json").read_bytes())
 specs=[("original_parser",parser,{n:pn[n]for n in ("scan","parse","node","decoded","read64","get","put")}),("original_numeric_value",value_raw,{n:vm["aliases"][n]for n in ("parse_decimal","format_bits")})]
 imports=[];proofs=[]
 for label,raw,roots in specs:
  old={f["name"]:f for f in assemble(raw).as_dict()["functions"]};selected=set();todo=list(roots.values())
  while todo:
   name=todo.pop()
   if name in selected:continue
   selected.add(name);todo.extend(op["attrs"]["function"]for b in old[name]["blocks"]for op in b["ops"]if op["op"]=="call")
  ordered=sorted(selected,key=lambda name:int(name[1:]));mapping={name:"f"+str(len(nodes)+len(imports)+i)for i,name in enumerate(ordered)};inverse={v:k for k,v in mapping.items()};rows={}
  if label=="original_parser":
   for name,target in pn.items():
    if target in mapping:
     alias=name if name in ("read64","get","put")else"json_"+name
     assert alias not in names;names[alias]=mapping[target];signatures[alias]=s.signature(old[target])
  else:
   for alias,target in roots.items():assert alias not in names;names[alias]=mapping[target];signatures[alias]=s.signature(old[target])
  redirects={mapping[pn[n]]:names["py_"+n]for n in ("value","decoded","key_order")}if label=="original_parser"else{}
  original_redirects={v:k for k,v in redirects.items()}
  for name in ordered:
   f=copy.deepcopy(old[name]);f["name"]=mapping[name];redirect_rows=[]
   for bi,b in enumerate(f["blocks"]):
    for oi,op in enumerate(b["ops"]):
     if op["op"]=="call":
      target=mapping[op["attrs"]["function"]];op["attrs"]["function"]=redirects.get(target,target)
      if target in redirects:redirect_rows.append([bi,oi,target,redirects[target]])
   back=copy.deepcopy(f);back["name"]=name
   for b in back["blocks"]:
    for op in b["ops"]:
     if op["op"]=="call":op["attrs"]["function"]=inverse[original_redirects.get(op["attrs"]["function"],op["attrs"]["function"])]
   assert back==old[name],(label,name)
   rows[name]={"destination":mapping[name],"inverse_ast_sha256":s.SHA(s.CANON(back)),"explicit_call_redirects":redirect_rows};imports.append(f)
  proofs.append({"label":label,"source":s.identity(raw),"roots":roots,"whole_imported_function_inverse_exact":rows})
 new=[];total=total_functions(nodes)
 for node in nodes:
  b=Builder(node,names,signatures,total);b.statements(node.body);new.append({"name":names[node.name],"params":[b.param(p)for p in b.params],"returns":[b.returns],"effects":["read","write","trap"],"entry":"b0","blocks":b.blocks})
 doc=compact({"schema":"hepta.hia.program.v8","module":"runtime_host_python_json_v1","functions":new+imports});doc["functions"]=doc["functions"][:len(new)]+imports
 raw,stats=s.checked_program(api,doc)
 proof={"schema":"hepta.runtime.host-python-json.author.v1","source":s.identity(raw),**stats,"aliases":names,"constants":constants,"original_parser_pseudo":s.identity(original_author),"complete_import_inverses":proofs,"explicit_original_parser_derivation":derivation,"pseudo":s.identity(own.encode()),"author":s.identity(Path(__file__).read_bytes()),"request":"HPJSRQ01/64: version,intmaxdigits,parse-container-budget,encode-container-budget,input-bytes,zero,zero + UTF8 surrogatepass text","response":"HPJSRS01/64: version,status,payload-bytes,parsed-node-count,zero,zero,zero + complete Python ensure_ascii sorted JSON fragment","statuses":{"0":"json.loads accepted and json.dumps accepted","1":"json.loads failure; complete input rendered as the original fallback string","2":"json.dumps container budget exceeded; no fragment"},"float_request":"HPJFRQ01/32: bits,zero,zero","float_response":"HPJFRS01/32: version,bytes,zero + Python JSON float representation","scope":"Explicit private parse/encode container budgets. Actual whole-helper CPython C-stack admission, startup limits and public controller remain integration obligations.","actual_complete_original_json_qualified":False,"hardware_network_public_qualified":False}
 return {"host_python_json.hepta":raw,"host_python_json_composition.json":s.ENCODE(proof)},proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for key in ("runtime","hepta","output"):p.add_argument("--"+key,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime,a.hepta);a.output.mkdir(parents=True,exist_ok=False)
 for name,raw in files.items():(a.output/name).write_bytes(raw)
 print(json.dumps({k:proof[k]for k in ("source","functions","blocks","operations")}),flush=True)
if __name__=="__main__":main()
