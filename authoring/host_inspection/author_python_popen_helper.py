#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Retain the entire qualified helper while binding its explicit Popen successor."""
from pathlib import Path
import argparse,ast,copy,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
INSERT="""    if status==4:
        if get(w,r+48)!=0:
            return INVALID
        put(w,MESSAGE,r+errstart)
        put(w,MESSAGE_SIZE,get(w,r+64))
        put(w,RETURNCODE,MAX)
        literal(w,768,7)
        put(w,DATA,768)
        put(w,DATA_SIZE,2)
        put(w,8,26)
        return AGAIN
"""
EDITS=[("status>3","status>4"),("if status==0 or status==2:","if status==0 or status==2 or status==4:"),("origin>228","origin>512"),("operation>41","operation>45"),("    put(w,OUT_RAW,r+128)",INSERT+"    put(w,OUT_RAW,r+128)")]
def original_response(r):
 text=(r/"authoring/host_inspection/python_helper_command.pseudo").read_text()
 node=next(n for n in ast.parse(text).body if isinstance(n,ast.FunctionDef)and n.name=="command_response")
 return "\n".join(text.splitlines()[node.lineno-1:node.end_lineno])+"\n"
COLLECTION="""def entry(s:readbuf,o:mutbuf,w:mutbuf) -> u32:
    if length(s)>=24 and read64(s,0)==REQUEST and read64(s,16)==3:
        return collect_helper(s,o,w)
    return helper_entry(s,o,w)

def collect_helper(s:readbuf,o:mutbuf,w:mutbuf) -> u64:
    if length(s)!=128 or read64(s,8)!=1 or read64(s,24)!=2:
        return INVALID
    at=32
    while at<128:
        if read64(s,at)!=0:
            return INVALID
        at=at+8
    if length(w)<8192:
        return SHORT
    if get(w,0)==0:
        fill_range(w,0,8192,0)
        put(w,0,STATE)
    if get(w,0)!=STATE:
        return INVALID
    while True:
        phase=get(w,8)
        if phase==0:
            put(w,TAIL,8192)
            put(w,8,500)
        elif phase==500:
            code=reserve(w,128)
            if code!=AGAIN:
                return code
            q=get(w,REQUEST_AT)
            fill_range(w,q,128,0)
            put(w,q,CAPTURE_REQUEST)
            put(w,q+8,1)
            put(w,q+120,2)
            return invoke(w,501,2)
        elif phase==501:
            code=after(w)
            if code!=AGAIN:
                return code
            r=get(w,168)
            if get(w,328)!=144 or get(w,r)!=CAPTURE_RESPONSE or get(w,r+8)!=1:
                return INVALID
            if get(w,r+16)!=0 or get(w,r+24)!=0 or get(w,r+32)!=0:
                return INVALID
            if get(w,r+40)!=128 or get(w,r+48)!=16 or get(w,r+56)!=144 or get(w,r+64)!=0:
                return INVALID
            if get(w,r+72)!=0 or get(w,r+80)!=0 or get(w,r+88)!=ERROR_META:
                return INVALID
            at=96
            while at<128:
                if get(w,r+at)!=0:
                    return INVALID
                at=at+8
            if get(w,r+128)>9223372036854775807 or get(w,r+136)>9223372036854775807:
                return INVALID
            put(w,704,get(w,r+128))
            put(w,712,get(w,r+136))
            put(w,8,502)
        elif phase==502:
            return collect_publish(o,w)
        elif phase==998:
            return retry_child(w)
        else:
            return INVALID
    return INVALID

def collect_publish(o:mutbuf,w:mutbuf) -> u64:
    needed=32+22+signed_width(get(w,704))+signed_width(get(w,712))
    if length(o)<needed:
        put(w,216,needed)
        return GROW_OUTPUT
    put(o,0,RESPONSE)
    put(o,8,1)
    put(o,16,needed-32)
    put(o,24,0)
    at=collect_prefix(o,32)
    at=signed_decimal(o,at,get(w,704))
    at=collect_middle(o,at)
    at=signed_decimal(o,at,get(w,712))
    store(o,at,125)
    if at+1!=needed:
        return INVALID
    put(w,8,0)
    return needed

def collect_prefix(o:mutbuf,at:u64) -> u64:
    store(o,at+0,123)
    store(o,at+1,34)
    store(o,at+2,114)
    store(o,at+3,101)
    store(o,at+4,116)
    store(o,at+5,105)
    store(o,at+6,114)
    store(o,at+7,101)
    store(o,at+8,100)
    store(o,at+9,34)
    store(o,at+10,58)
    return at+11

def collect_middle(o:mutbuf,at:u64) -> u64:
    store(o,at+0,44)
    store(o,at+1,34)
    store(o,at+2,97)
    store(o,at+3,99)
    store(o,at+4,116)
    store(o,at+5,105)
    store(o,at+6,118)
    store(o,at+7,101)
    store(o,at+8,34)
    store(o,at+9,58)
    return at+10

"""
def expected_pseudo(r):
 original=original_response(r);changed=original
 for before,after in EDITS:assert changed.count(before)==1;changed=changed.replace(before,after,1)
 inverse=changed
 for before,after in reversed(EDITS):assert inverse.count(after)==1;inverse=inverse.replace(after,before,1)
 assert inverse==original
 return COLLECTION+changed,original
def outputs(runtime,hepta):
 r=runtime.resolve(strict=True);sp=importlib.util.spec_from_file_location("popen_helper_support",r/"authoring/public_publication_v1/source_support.py");s=importlib.util.module_from_spec(sp);sp.loader.exec_module(s);api=s.tools(hepta);Builder,compact,total_functions,assemble,render=api
 source=(r/"native/host_python_helper_command.hepta").read_bytes();assert s.SHA(source)=="21c7e7fe3b80bb0b6fdc8420889658da40a8be282de51f33f9da61b88bdd6bac"
 meta=json.loads((r/"native/host_python_helper_command_composition.json").read_bytes());doc=assemble(source).as_dict();old={f["name"]:f for f in doc["functions"]};assert len(old)==38
 pseudo=(HERE/"python_popen_helper.pseudo").read_text();expected,original=expected_pseudo(r);assert pseudo==expected
 constants=dict(meta["constants"]);bindings={"REQUEST":"HPPMRQ01","RESPONSE":"HPPMRS01","STATE":"HPPMWS01","CAPTURE_REQUEST":"HPPNRQ01","CAPTURE_RESPONSE":"HPPNRP01"};replacements={constants[k]:s.WORD(v)for k,v in bindings.items()};constants.update({k:s.WORD(v)for k,v in bindings.items()})
 nodes=s.parsed_nodes(pseudo,constants);new={n.name:"f"+str(i)for i,n in enumerate(nodes)};order=sorted(old,key=lambda n:int(n[1:]));mapping={n:"f"+str(len(nodes)+i)for i,n in enumerate(order)}
 aliases=dict(meta["aliases"]);aliases["helper_entry"]=aliases["entry"]
 names=dict(new,**{n:mapping[t]for n,t in aliases.items()if n not in new});signatures={n.name:([p.annotation.id for p in n.args.args],n.returns.id)for n in nodes};signatures.update({n:s.signature(old[t])for n,t in aliases.items()if n not in new})
 redirect={meta["aliases"]["command_response"]:new["command_response"]};retained=[];inverses={};counts={k:0 for k in bindings}
 for name in order:
  f=copy.deepcopy(old[name]);f["name"]=mapping[name];calls=[];values=[]
  for bi,block in enumerate(f["blocks"]):
   for oi,op in enumerate(block["ops"]):
    if op["op"]=="call":
     before=op["attrs"]["function"];after=redirect[before]if before in redirect else mapping[before];op["attrs"]["function"]=after;calls.append([bi,oi,before,after])
    elif op["op"]=="const":
     before=op["attrs"].get("value")
     if isinstance(before,int)and before in replacements:
      after=replacements[before];op["attrs"]["value"]=after;values.append([bi,oi,before,after])
      for k in bindings:
       if meta["constants"][k]==before:counts[k]+=1
  back=copy.deepcopy(f);back["name"]=name
  for bi,oi,before,after in calls:
   assert back["blocks"][bi]["ops"][oi]["attrs"]["function"]==after;back["blocks"][bi]["ops"][oi]["attrs"]["function"]=before
  for bi,oi,before,after in values:
   assert back["blocks"][bi]["ops"][oi]["attrs"]["value"]==after;back["blocks"][bi]["ops"][oi]["attrs"]["value"]=before
  assert back==old[name];inverses[name]={"destination":mapping[name],"whole_inverse_ast_sha256":s.SHA(s.CANON(back)),"complete_call_relocation_inverse":calls,"explicit_private_protocol_constant_inverse":values};retained.append(f)
 assert all(counts.values()),counts
 generated=[]
 for n in nodes:
  b=Builder(n,names,signatures,total_functions(nodes));b.statements(n.body);generated.append(dict(name=names[n.name],params=[b.param(p)for p in b.params],returns=[b.returns],effects=["read","write","trap"],entry="b0",blocks=b.blocks))
 result=compact(dict(schema=doc["schema"],module="runtime_host_python_popen_helper_v1",functions=generated+retained));result["functions"]=result["functions"][:len(nodes)]+retained
 raw,stats=s.checked_program(api,result)
 proof={"schema":"hepta.runtime.host-python-popen.helper.author.v1","source":s.identity(raw),**stats,"aliases":names,"constants":constants,"fields":meta["fields"],"complete_original_source":s.identity(source),"all_38_original_functions_inverse_exact":inverses,"only_original_call_redirects":redirect,"explicit_private_protocol_bindings":bindings,"all_protocol_replacement_counts":counts,"complete_original_command_response":s.identity(original.encode()),"complete_original_command_response_inverse_exact":True,"response_policy_edits":EDITS,"fixed_output_decoding_JSON_exception_order_unchanged":True,"original_compiler_and_buffer_limits_unchanged":True,"actual_original_qualified":False,"full_Popen_communicate_and_startup_qualified":False,"whole_public_Host_qualified":False,"collection_request":"HPPMRQ01/128 kind3 generation2; all remaining words zero; complete cycle destructors only","automatic_CPython_GC_trigger_schedule_qualified":False,"author":s.identity(Path(__file__).read_bytes()),"pseudo":s.identity(pseudo.encode())}
 return {"host_python_popen_helper.hepta":raw,"host_python_popen_helper_composition.json":s.ENCODE(proof)},proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime,a.hepta);a.output.mkdir(parents=True,exist_ok=False)
 for n,b in files.items():q=a.output/n;q.write_bytes(b);q.chmod(0o644)
 print(json.dumps({k:proof[k]for k in("source","functions","blocks","operations")}),flush=True)
if __name__=="__main__":main()
