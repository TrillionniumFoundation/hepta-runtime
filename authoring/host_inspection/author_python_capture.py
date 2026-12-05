#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compose complete Python command capture, child FD closure and failure origins."""
from pathlib import Path
import argparse,ast,copy,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
EXTRA={"ORIGIN_PHASE":66304,"ORIGIN_OPERATION":66312,"ORIGIN_FILENAME":66320,"FD_KEEP":66328,"FD_DIRECTORY":66336,"FD_DIRECTORY_RAW":66344,"FD_USED":66352,"FD_POSITION":66360,"FD_BOUND":66368,"FD_NEXT":66376,"FD_STAGE":66384,"FD_CLOEXEC_STATE":66392,"FD_PATH":66432,"FD_LIMITBUF":66464}
def outputs(runtime,hepta):
 r=runtime.resolve(strict=True)
 spec=importlib.util.spec_from_file_location("python_capture_source_support",r/"authoring/public_publication_v1/source_support.py");s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s);api=s.tools(hepta)
 Builder,compact,total_functions,assemble,render=api
 source=(r/"native/host_python_command.hepta").read_bytes();assert s.SHA(source)=="a45ab2301be3446f8acfc92b16a7467c83ca41df5663581f31937639b6b449e4"
 meta=json.loads((r/"native/host_python_command_composition.json").read_bytes());origin=assemble(source).as_dict();old={f["name"]:f for f in origin["functions"]}
 pseudo=(HERE/"python_capture.pseudo").read_text();constants=dict(meta["constants"],**EXTRA)
 constants.update(REQUEST=s.WORD("HOPCRQ01"),WORK=s.WORD("HOPCWS01"),RESPONSE=s.WORD("HOPCRS01"),ERROR_META=s.WORD("HPCERR01"),DEFAULT_PATH_A=s.WORD("/bin:/us"),DEFAULT_PATH_B=int.from_bytes(b"r/bin\0\0\0","little"),PROC_PATH_A=s.WORD("/proc/se"),PROC_PATH_B=int.from_bytes(b"lf/fd\0\0\0","little"))
 nodes=s.parsed_nodes(pseudo,constants);new={n.name:"f"+str(i)for i,n in enumerate(nodes)}
 redirects={meta["aliases"][name]:new[name]for name in new if name in meta["aliases"]}
 aliases=dict(meta["aliases"],initialize_original=meta["aliases"]["initialize"],child_original=meta["aliases"]["child"],complete_original=meta["aliases"]["complete"])
 calls={n.func.id for node in nodes for n in ast.walk(node)if isinstance(n,ast.Call)and isinstance(n.func,ast.Name)}
 roots={name:aliases[name]for name in calls if name in aliases and name not in new}
 closure=set();queue=list(roots.values())
 while queue:
  name=queue.pop()
  if name in closure:continue
  assert name in old;closure.add(name)
  queue.extend(op["attrs"]["function"]for b in old[name]["blocks"]for op in b["ops"]if op["op"]=="call"and op["attrs"]["function"]not in redirects)
 ordered=sorted(closure,key=lambda n:int(n[1:]));mapping={name:"f"+str(len(nodes)+i)for i,name in enumerate(ordered)}
 names=dict(new,**{name:mapping[target]for name,target in roots.items()})
 signatures={node.name:([p.annotation.id for p in node.args.args],node.returns.id)for node in nodes}
 signatures.update({name:s.signature(old[target])for name,target in roots.items()})
 generated=[];total=total_functions(nodes)
 for node in nodes:
  b=Builder(node,names,signatures,total);b.statements(node.body);generated.append(dict(name=names[node.name],params=[b.param(p)for p in b.params],returns=[b.returns],effects=["read","write","trap"],entry="b0",blocks=b.blocks))
 retained=[];proofs={}
 for name in ordered:
  f=copy.deepcopy(old[name]);f["name"]=mapping[name];changes=[]
  for bi,block in enumerate(f["blocks"]):
   for oi,op in enumerate(block["ops"]):
    if op["op"]=="call":
     before=op["attrs"]["function"];after=redirects[before]if before in redirects else mapping[before];op["attrs"]["function"]=after;changes.append([bi,oi,before,after])
  back=copy.deepcopy(f);back["name"]=name
  for bi,oi,before,after in changes:
   assert back["blocks"][bi]["ops"][oi]["attrs"]["function"]==after;back["blocks"][bi]["ops"][oi]["attrs"]["function"]=before
  assert back==old[name]
  proofs[name]={"destination":f["name"],"ast_sha256":s.SHA(s.CANON(back)),"complete_call_relocation_inverse":changes};retained.append(f)
 document=dict(schema=origin["schema"],module="runtime_host_python_capture_v1",functions=generated+retained)
 compacted=compact(document);gen_names=set(new.values());document["functions"]=[f for f in compacted["functions"]if f["name"]in gen_names]+retained
 raw,stats=s.checked_program(api,document)
 proof=dict(schema="hepta.runtime.host-python-capture.author.v1",source=s.identity(raw),**stats,aliases=names,constants=constants,fields=dict(meta["fields"],**EXTRA),source_import=s.identity(source),imports_inverse_ast_exact=proofs,explicit_original_call_redirects=redirects,complete_transitive_capture_closure=True,original_timed_and_raw_modules_unchanged=True,original_compiler_limits_unchanged=True,read_quantum=32768,stdin_quantum=4096,pipes_remain_blocking=True,child_close_fds="original Linux close_range then /proc/self/fd then original signed-int sysconf bound",child_signal_restore_failures_ignored=True,original_open_noraise_EINTR_falls_back_without_retry=True,complete_cloexec_cache_states=True,original_directory_fd_zero_supported=True,original_Py_MIN_double_sysconf_observation=True,child_error_word="errno12 phase8 operation8 filename1; same complete eight-byte pipe",request="HOPCRQ01/128 positive binary64 timeout <=300; word72 original cloexec cache selector 0=works,1=unknown,2=unsupported; complete original vectors/stdin",response="HOPCRS01/128 complete borrowed streams plus HPCERR01/40 complete failure origin",new_effects={41:"child-only owned FD query, raw prlimit64, close_range, close and FD flag primitives; policy stays HIA"},actual_original_policy_and_physical_commands_qualified=False,public_Host_qualified=False,author=s.identity(Path(__file__).read_bytes()),pseudo=s.identity(pseudo.encode()))
 return {"host_python_capture.hepta":raw,"host_python_capture_composition.json":s.ENCODE(proof)},proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime,a.hepta);a.output.mkdir(parents=True,exist_ok=False)
 for name,raw in files.items():(a.output/name).write_bytes(raw)
 print(json.dumps({k:proof[k]for k in("source","functions","blocks","operations")}),flush=True)
if __name__=="__main__":main()
