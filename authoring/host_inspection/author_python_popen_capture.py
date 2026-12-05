#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compose fixed bare-command Popen constructor and retained capture as separate bounded HIA modules."""
from pathlib import Path
import argparse,ast,copy,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
FIELDS={n:66504+i*8 for i,n in enumerate(("P_INIT","P_IOCTL","P_CTOR","P_OBJECTS","P_CHILD_CLOSED","P_PIPE_RFIELD","P_PIPE_WFIELD","P_PIPE_NEXT","P_PIPE_SELECT","P_PIPE_ERROR","P_FORK_ERROR","P_PENDING_ERROR","P_ERROR_USED","P_CLEAN_INDEX","P_CLEAN_FIELD","P_CURSOR","P_MASK_OLD","P_MASK_SET","P_MASK_TEMP","P_SIGNAL","P_SIGNAL_BIT","P_HEX_AT","P_HEX_SIZE","P_NOEXEC"))}
FIELDS.update(P_ACTION=66816,P_OLD_ACTION=66864,P_STAT=66912,P_HEX=67064,P_ERROR_PREFIX=67080,P_COLON=67088,P_NOEXEC_LITERAL=67096,P_DUP_TARGET=67112,P_DUP_TOKEN=67120,P_SIG_MODE=67128,P_SIG_ERROR=67136,P_ABORT_OLD=67144,P_ABORT_SET=67152,P_CYCLE=67160,P_GC_CURSOR=67168,P_GC_RETIRED=67176,P_GC_ACTIVE=67184,P_END=67192)
def outputs(runtime,hepta):
 r=runtime.resolve(strict=True);sp=importlib.util.spec_from_file_location("popen_capture_source_support",r/"authoring/public_publication_v1/source_support.py");s=importlib.util.module_from_spec(sp);sp.loader.exec_module(s);api=s.tools(hepta)
 source=(r/"native/host_python_fork_capture.hepta").read_bytes();assert s.SHA(source)=="8325963275d1c0344bacf3786d8c52d52e86663f8d5b6fa24b5578ba0faae1c4"
 meta=json.loads((r/"native/host_python_fork_capture_composition.json").read_bytes());original=api[3](source).as_dict();old={f["name"]:f for f in original["functions"]}
 constants=dict(meta["constants"],**FIELDS)
 constants.update(POPEN_REQUEST=s.WORD("HPPNRQ01"),POPEN_RESPONSE=s.WORD("HPPNRS01"),POPEN_PRIVATE=s.WORD("HPPNPV01"),NAMESPACE_RETURN=0xffffffed,ALL_SIGNALS=((1<<64)-1)^((1<<31)|(1<<32)),OSERROR_PREFIX=s.WORD("OSError:"),NOEXEC_LITERAL=int.from_bytes(b"noexec\0\0","little"))
 files={};proofs={}
 for role in("constructor","capture"):
  pseudo=(HERE/("python_popen_"+role+".pseudo")).read_text()
  raw,proof=compose(s,api,original,old,meta,constants,pseudo,role,source)
  stem="host_python_popen_"+role;files[stem+".hepta"]=raw;files[stem+"_composition.json"]=s.ENCODE(proof);proofs[role]=proof
 return files,proofs
def compose(s,api,original,old,meta,constants,pseudo,role,source):
 Builder,compact,total_functions,assemble,render=api
 nodes=s.parsed_nodes(pseudo,constants);new={n.name:"f"+str(i)for i,n in enumerate(nodes)}
 redirects={meta["aliases"][n]:new[n]for n in new if n in meta["aliases"]}
 aliases=dict(meta["aliases"])
 aliases.update(capture_initialize=meta["aliases"]["initialize"],capture_complete=meta["aliases"]["complete"],capture_child=meta["aliases"]["child"])
 calls={n.func.id for node in nodes for n in ast.walk(node)if isinstance(n,ast.Call)and isinstance(n.func,ast.Name)}
 roots={n:aliases[n]for n in calls if n in aliases and n not in new}
 closure=set();queue=list(roots.values())
 while queue:
  name=queue.pop()
  if name in closure:continue
  assert name in old;closure.add(name)
  queue.extend(op["attrs"]["function"]for block in old[name]["blocks"]for op in block["ops"]if op["op"]=="call"and op["attrs"]["function"]not in redirects)
 ordered=sorted(closure,key=lambda n:int(n[1:]));mapping={n:"f"+str(len(nodes)+i)for i,n in enumerate(ordered)}
 names=dict(new,**{n:mapping[t]for n,t in roots.items()})
 signatures={n.name:([p.annotation.id for p in n.args.args],n.returns.id)for n in nodes};signatures.update({n:s.signature(old[t])for n,t in roots.items()})
 generated=[];total=total_functions(nodes)
 for node in nodes:
  b=Builder(node,names,signatures,total);b.statements(node.body);generated.append({"name":names[node.name],"params":[b.param(p)for p in b.params],"returns":[b.returns],"effects":["read","write","trap"],"entry":"b0","blocks":b.blocks})
 retained=[];inverses={}
 for n in ordered:
  f=copy.deepcopy(old[n]);f["name"]=mapping[n];changes=[]
  for bi,block in enumerate(f["blocks"]):
   for oi,op in enumerate(block["ops"]):
    if op["op"]=="call":
     before=op["attrs"]["function"];after=redirects[before]if before in redirects else mapping[before];op["attrs"]["function"]=after;changes.append([bi,oi,before,after])
  back=copy.deepcopy(f);back["name"]=n
  for bi,oi,before,after in changes:
   assert back["blocks"][bi]["ops"][oi]["attrs"]["function"]==after;back["blocks"][bi]["ops"][oi]["attrs"]["function"]=before
  assert back==old[n]
  inverses[n]={"destination":mapping[n],"whole_inverse_ast_sha256":s.SHA(s.CANON(back)),"complete_call_relocation_inverse":changes};retained.append(f)
 doc=compact(dict(schema=original["schema"],module="runtime_host_python_popen_"+role+"_v1",functions=generated+retained));doc["functions"]=doc["functions"][:len(nodes)]+retained
 raw,stats=s.checked_program(api,doc)
 proof={"schema":"hepta.runtime.host-python-popen."+role+".author.v1","source":s.identity(raw),**stats,"aliases":names,"constants":constants,"fields":dict(meta["fields"],**FIELDS),"complete_predecessor_source":s.identity(source),"complete_transitive_original_functions_inverse_exact":inverses,"explicit_original_call_redirects":redirects,"fixed_profile":"bare ASCII executable; inherited stdin; binary capture; original text wrapper construction under UTF-8/ASCII","request":"HPPNRQ01/128 with complete unchanged argv and environment vector extents","response":"HPPNRS01/128; statuses0..3 original; status4 complete plain exception text in stderr bytes","constructor_uses_original_effect21_shared_namespace":True,"old_52_and_55_function_profiles_unchanged":True,"original_compiler_and_buffer_limits_unchanged":True,"actual_original_constructor_qualified":False,"complete_communicate_fault_domain_qualified":False,"full_startup_and_public_Host_qualified":False,"automatic_CPython_GC_trigger_schedule_qualified":False,"explicit_full_collection_of_constructor_cycles":True,"author":s.identity(Path(__file__).read_bytes()),"pseudo":s.identity(pseudo.encode())}
 return raw,proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();files,proofs=outputs(a.runtime,a.hepta);a.output.mkdir(parents=True,exist_ok=False)
 for n,b in files.items():q=a.output/n;q.write_bytes(b);q.chmod(0o644)
 print(json.dumps({role:{k:p[k]for k in("source","functions","blocks","operations")}for role,p in proofs.items()}),flush=True)
if __name__=="__main__":main()
