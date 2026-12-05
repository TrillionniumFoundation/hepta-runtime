#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compose the original fixed-PATH command helper through pinned HIA children."""
from pathlib import Path
import argparse,ast,copy,importlib.util,json,struct,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
FIELDS={"KIND":24,"CODEC":32,"ARGC":40,"ENVC":48,"ARGSIZE":56,"ENVSIZE":64,"INTMAXDIGITS":72,"PARSEBUDGET":80,"ENCODEBUDGET":88,"CLOEXEC":96,"TAIL":104,"RETURNCODE":128,"REQUEST_AT":512,"REQUEST_SIZE":520,"REPLY_AT":528,"ERROR_NUMBER":536,"ERROR_FILENAME":544,"OUT_RAW":552,"OUT_RAW_SIZE":560,"ERR_RAW":568,"ERR_RAW_SIZE":576,"STDERR_JSON":584,"STDERR_JSON_SIZE":592,"DATA":600,"DATA_SIZE":608,"OUT_TEXT":616,"OUT_SIZE":624,"ERR_TEXT":632,"ERR_SIZE":640,"MESSAGE":648,"MESSAGE_SIZE":656,"BAD_RAW":664,"BAD_SIZE":672,"DECODE_START":680,"DECODE_END":688,"DECODE_REASON":696,"RESULT_STATUS":704}
LITERALS={1:'{"exit_code": ',2:', "stderr": ',3:', "stdout": ',5:'{"data": ',6:', "exit_code": ',7:'""',8:'utf-8',9:'ascii',10:'invalid start byte',11:'invalid continuation byte',12:'unexpected end of data',13:'ordinal not in range(128)'}
def literal_pseudo():
 lines=["def literal(o:mutbuf,at:u64,kind:u64) -> u64:"]
 for key,value in LITERALS.items():
  raw=value.encode();lines.append("    if kind=="+str(key)+":");at=0
  while at+8<=len(raw):lines.append("        put(o,at+"+str(at)+","+str(int.from_bytes(raw[at:at+8],"little"))+")");at+=8
  while at<len(raw):lines.append("        store(o,at+"+str(at)+","+str(raw[at])+")");at+=1
  lines.append("        return at+"+str(len(raw)))
 lines.append("    return at");lines.append("");lines.append("def literal_size(kind:u64) -> u64:")
 for key,value in LITERALS.items():lines.extend(["    if kind=="+str(key)+":","        return "+str(len(value.encode()))])
 lines.append("    return 0");return "\n".join(lines)+"\n"
def outputs(runtime,hepta):
 r=runtime.resolve(strict=True);sp=importlib.util.spec_from_file_location("python_helper_command_support",r/"authoring/public_publication_v1/source_support.py");s=importlib.util.module_from_spec(sp);sp.loader.exec_module(s);api=s.tools(hepta)
 Builder,compact,total_functions,assemble,render=api
 service=(r/"native/host_service_collector.hepta").read_bytes();assert s.SHA(service)=="d57d9b571c3f326a0f2164f2991a671d5d9b42c66cc57ec5dffa2d2eb29e1cf7"
 capture=(r/"native/host_python_capture.hepta").read_bytes();assert s.SHA(capture)=="081054158123ce4008ec41ab26666c792df95a646f7ddd8b0ee31626205c55b9"
 sm=json.loads((r/"native/host_service_collector_composition.json").read_bytes());cm=json.loads((r/"native/host_python_capture_composition.json").read_bytes())
 constants=dict(sm["constants"],**FIELDS);constants.update(RESOURCE=0xfffffffc,EIGHT=struct.unpack("<Q",struct.pack("<d",8.))[0],TEN=struct.unpack("<Q",struct.pack("<d",10.))[0])
 for name,value in {"REQUEST":"HPCMRQ01","RESPONSE":"HPCMRS01","STATE":"HPCMWS01","CAPTURE_REQUEST":"HOPCRQ01","CAPTURE_RESPONSE":"HOPCRP01","ERROR_META":"HPCERR01","CODEC_REQUEST":"HOBERQ01","CODEC_RESPONSE":"HOBERS01","JSON_REQUEST":"HPJSRQ01","JSON_RESPONSE":"HPJSRS01","QUOTE_REQUEST":"HPJQRQ01","QUOTE_RESPONSE":"HPJQRS01","EXCEPTION_REQUEST":"HPYERQ01","EXCEPTION_RESPONSE":"HPYERS01"}.items():constants[name]=s.WORD(value)
 own=(HERE/"python_helper_command.pseudo").read_text();pseudo=own+"\n"+literal_pseudo();nodes=s.parsed_nodes(pseudo,constants);names={n.name:"f"+str(i)for i,n in enumerate(nodes)};signatures={n.name:([p.annotation.id for p in n.args.args],n.returns.id)for n in nodes}
 imports=[];proofs=[]
 specs=[("original_service_effect_protocol",service,{n:sm["aliases"][n]for n in ["read64","get","put","effect","child","check_child","retry_child","decimal"]}),("original_capture_complete_vector_admission",capture,{"vector_valid":cm["aliases"]["vector_valid"]})]
 for label,source,roots in specs:
  old={f["name"]:f for f in assemble(source).as_dict()["functions"]};seen=set();todo=list(roots.values())
  while todo:
   name=todo.pop()
   if name in seen:continue
   seen.add(name);todo.extend(op["attrs"]["function"]for block in old[name]["blocks"]for op in block["ops"]if op["op"]=="call")
  order=sorted(seen,key=lambda n:int(n[1:]));mapping={name:"f"+str(len(nodes)+len(imports)+i)for i,name in enumerate(order)};inverse={v:k for k,v in mapping.items()};rows={}
  for alias,target in roots.items():assert alias not in names;names[alias]=mapping[target];signatures[alias]=s.signature(old[target])
  for name in order:
   f=copy.deepcopy(old[name]);f["name"]=mapping[name]
   for block in f["blocks"]:
    for op in block["ops"]:
     if op["op"]=="call":op["attrs"]["function"]=mapping[op["attrs"]["function"]]
   back=copy.deepcopy(f);back["name"]=inverse[back["name"]]
   for block in back["blocks"]:
    for op in block["ops"]:
     if op["op"]=="call":op["attrs"]["function"]=inverse[op["attrs"]["function"]]
   assert back==old[name];rows[name]={"destination":mapping[name],"complete_inverse_ast_sha256":s.SHA(s.CANON(back))};imports.append(f)
  proofs.append({"label":label,"source":s.identity(source),"whole_imported_functions":rows})
 generated=[];total=total_functions(nodes)
 for node in nodes:
  b=Builder(node,names,signatures,total);b.statements(node.body);generated.append({"name":names[node.name],"params":[b.param(p)for p in b.params],"returns":[b.returns],"effects":["read","write","trap"],"entry":"b0","blocks":b.blocks})
 document=compact({"schema":"hepta.hia.program.v8","module":"runtime_host_python_helper_command_v1","functions":generated+imports});document["functions"]=document["functions"][:len(nodes)]+imports
 raw,stats=s.checked_program(api,document);original=(r/"src/mcp/runtime/inspect.rs").read_bytes();assert s.SHA(original)=="be9416a05d0a48ae63665ff3d2cca6f84bb4fb7231e8159754dba0d66b396aa2"
 proof={"schema":"hepta.runtime.host-python-helper-command.author.v1","source":s.identity(raw),**stats,"aliases":names,"constants":constants,"fields":FIELDS,"original_complete_inspect_source":s.identity(original),"complete_import_inverses":proofs,"literal_bytes":{str(k):v.encode().hex()for k,v in LITERALS.items()},"request":"HPCMRQ01/128 version,kind1hardware2network,codec1UTF8or2ASCII,argc,envc,argvbytes,envbytes,intmaxdigits,parsebudget,encodebudget,cloexec-cache,4zero + full vectors; actual fixed-helper ASCII bare argv0; inherited stdin","response":"HPCMRS01/32 version,complete JSON fragment length,status0success2explicit-private-dumps-budget-failure","fixed_children":{"2":"complete HOPCRQ01 command capture","12":"HOBERQ01 strict newline/strip codec","13":"HPJSRQ01 + HPJQRQ01 complete JSON/string","15":"HPYERQ01 complete exception and Linux C strerror"},"original_hardware_timeout_seconds":8,"original_network_timeout_seconds":10,"stdout_then_stderr_decode_before_network_json_loads":True,"all_environment_vector_bytes_preserved":True,"original_fixed_argv_ASCII_and_PATH_domain":True,"compiler_limits_unchanged":True,"actual_command_helper_qualified":False,"Popen_constructor_lifetime_qualified":False,"whole_startup_codec_and_public_Host_qualified":False,"author":s.identity(Path(__file__).read_bytes()),"pseudo":s.identity(own.encode())}
 return {"host_python_helper_command.hepta":raw,"host_python_helper_command_composition.json":s.ENCODE(proof)},proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime,a.hepta);a.output.mkdir(parents=True,exist_ok=False)
 for name,raw in files.items():(a.output/name).write_bytes(raw)
 print(json.dumps({k:proof[k]for k in("source","functions","blocks","operations")}),flush=True)
if __name__=="__main__":main()
