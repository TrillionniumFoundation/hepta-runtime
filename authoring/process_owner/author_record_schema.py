#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive the complete owned JobRecord raw typed reader from the whole config JSON graph."""
from pathlib import Path
import argparse,ast,copy,hashlib,importlib.util,json,re,struct,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
PINS={
 "native/process_config_json.hepta":(246168,"e63cb7e6807c1d5d3d3b330f105780735d68830cdfc74ad1c74ffa2537345040"),
 "authoring/process_owner/config_author.py":(11871,"2233926240825e4a46aef118f7147024b4f4cea57bbc72b590a01e060691bbb8"),
 "authoring/public_publication_v1/source_support.py":(10613,"2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"),
 "src/mcp/runtime/jobs.rs":(262681,"f3887a9d5cc8d997bff230be1296242c7bf0f110680a5e6479066b20f5ab8c0c"),
 "src/mcp/runtime/config.rs":(29552,"229b014811d8f79fdcf6b51da405db460a291af487cdb790827f2ba2dd2481bc")}
def load(name,path):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["runtime","hepta","output"]:p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute()
 for n,want in PINS.items():
  b=(r/n).read_bytes();assert(len(b),hashlib.sha256(b).hexdigest())==want,n
 support=load("record_schema_support",r/"authoring/public_publication_v1/source_support.py");old_author=load("record_complete_config_author",r/"authoring/process_owner/config_author.py");api=support.tools(a.hepta);assemble,render=api[3:]
 raw=(r/"native/process_config_json.hepta").read_bytes();before=assemble(raw).as_dict();old={f["name"]:f for f in before["functions"]};seed=copy.deepcopy(before);aliases=dict(entry="f0",parse_value="f1",initialize_fields="f2",serialize_scalar="f13",schema_init="f19",schema_type="f24",get="f37",put="f38",read_word="f39",node="f6",node_put="f7",allocate="f4",number_span="f34",emit="f14",div10="f18")
 interpreter_source=(r/"authoring/process_owner/config_author.py").read_text()
 interpreter_tree=ast.parse(interpreter_source);interpreter_before=ast.get_source_segment(interpreter_source,next(n for n in interpreter_tree.body if isinstance(n,ast.FunctionDef)and n.name=="static_memory"))
 move_before='   elif o["op"]=="buffer.store":memory[a[1]]=a[2]'
 move_after=move_before+'\n   elif o["op"]=="buffer.move_within":memory[a[1]:a[1]+a[3]]=bytes(memory[a[2]:a[2]+a[3]])'
 assert interpreter_before.count(move_before)==1
 interpreter_after=interpreter_before.replace(move_before,move_after,1)
 assert interpreter_after.replace(move_after,move_before,1)==interpreter_before
 interpreter_namespace={"struct":struct};exec(compile(interpreter_after,"<complete-static-initializer-successor>","exec"),interpreter_namespace)
 memory=interpreter_namespace["static_memory"](old,"f19","f38");assert memory[21632:23552]==bytes(23552-21632)
 assert memory[18432:18432+760]==memory[9456:9456+760],"original whole Host field-table copy"
 retained={}
 def clone(name,alias):
  f=copy.deepcopy(old[name]);f["name"]="f"+str(len(seed["functions"]));seed["functions"].append(f);aliases[alias]=f["name"];return f
 for n,alias in [("f0","retained_entry"),("f1","retained_parse_value"),("f2","retained_initialize_fields"),("f13","retained_serialize_scalar"),("f19","retained_schema_init"),("f24","retained_schema_type")]:
  retained[n]=clone(n,alias)["name"]
 record_entry=clone("f0","record_entry");record_parse=clone("f40","record_parse")
 word=support.WORD;old_magic=word("HRCFGJ01");new_magic=word("HPRCRQ01");delta=[]
 def change(function,b,index,after):
  prior=copy.deepcopy(b["ops"][index]);b["ops"][index]=after;delta.append(dict(function=function["name"],block=b["id"],index=index,before=prior,after=copy.deepcopy(after)))
 for f in [record_entry,record_parse]:
  magic_changes=0
  for b in f["blocks"]:
   for i,o in enumerate(b["ops"]):
    if o["op"]=="const" and o["attrs"].get("value")==old_magic:
     z=copy.deepcopy(o);z["attrs"]["value"]=new_magic;change(f,b,i,z);magic_changes+=1
    elif f is record_entry and o["op"]=="call" and o["attrs"]["function"]=="f40":
     z=copy.deepcopy(o);z["attrs"]["function"]=record_parse["name"];change(f,b,i,z)
  assert magic_changes==1
 # Only the explicit new parser installs type120 constants. The retained parser
 # clears all bytes0..2048 before its schema call, keeping original scratch exact.
 b=next(x for x in old["f40"]["blocks"]if x["id"]=="b17");assert any(o["op"]=="const"and o["attrs"].get("value")==2048 for o in b["ops"])
 original_parse=next(x for x in seed["functions"]if x["name"]=="f40");admission_changes=0
 for b in original_parse["blocks"]:
  for i,o in enumerate(b["ops"]):
   if b["id"]=="b6" and o["op"]=="call"and o["attrs"]["function"]=="f24":
    z=copy.deepcopy(o);z["attrs"]["function"]=retained["f24"];change(original_parse,b,i,z);admission_changes+=1
 assert admission_changes==1
 b=next(x for x in record_parse["blocks"]if x["id"]=="b19");assert b["ops"][0]["op"]=="call"and b["ops"][0]["attrs"]==dict(function="f19")
 workspace=b["ops"][0]["args"][0];serial=max(int(v["name"][1:])for z in record_parse["blocks"]for o in z["ops"]for v in o["out"])+1
 va,vb,vc=["v"+str(serial+i)for i in range(3)]
 added=[dict(op="const",args=[],attrs=dict(value=2000),out=[dict(name=va,type="u64")]),dict(op="const",args=[],attrs=dict(value=120),out=[dict(name=vb,type="u64")]),dict(op="call",args=[workspace,va,vb],attrs=dict(function="f38"),out=[dict(name=vc,type="u64")])]
 b["ops"][:0]=added
 jobs=(r/"src/mcp/runtime/jobs.rs").read_text();start=jobs.index("macro_rules! job_record_schema {");marker="job_record_schema!(JobRecord, String);";end=jobs.index(marker,start)+len(marker);whole=jobs[start:end]
 expected=["execution_mode","system_jobctl","id","host","ssh_target","unit","remote_job_dir","executable","args","cwd","env_keys","created_unix_ms","idempotency_key","request_fingerprint","request_digest","launch_state","launch_error"]
 fields=[];attr=""
 mapping={"ExecutionMode":11,"bool":2,"String":1,"Vec<String>":201,"Option<String>":1001,"u128":8,"u64":3}
 for line in whole.splitlines():
  if line.startswith("\t\t\t#[serde("):attr=line.strip();continue
  match=re.fullmatch(r"\t\t\t([a-z_]+): (.*),",line)
  if match:
   name,kind=match.groups();kind=kind.replace("$text","String");assert kind in mapping
   optional=kind.startswith("Option<");required=not attr and not optional
   assert not attr or attr in ['#[serde(default)]','#[serde(default = "default_launch_state")]']
   fields.append(dict(name=name,rust_type=kind,native_type=mapping[kind],required=required,serde_attribute=attr));attr=""
 assert [x["name"]for x in fields]==expected and 'deny_unknown_fields'not in whole
 assert 'fn default_launch_state() -> String {\n\t"launched".to_string()\n}'in jobs
 table=bytearray(1920);base=21632;header=21632;descriptors=21760;names=22528;cursor=names
 def put(at,v):struct.pack_into("<Q",table,at-base,v)
 required=sum(1<<i for i,x in enumerate(fields)if x["required"])
 for i,v in enumerate([descriptors,len(fields),required,0,0,0,0,0]):put(header+i*8,v)
 for i,x in enumerate(fields):
  name=x["name"].encode()
  for j,v in enumerate([cursor,len(name),x["native_type"],0,int(x["required"])]):put(descriptors+i*40+j*8,v)
  table[cursor-base:cursor-base+len(name)]=name;cursor+=len(name)
 assert cursor<base+len(table)
 init="def schema_init(w:mutbuf) -> u64:\n    retained_schema_init(w)\n    if get(w,2000)!=120:\n        return 0\n"
 for at in range(0,len(table),8):
  value=struct.unpack_from("<Q",table,at)[0]
  if value:init+="    put(w,"+str(base+at)+","+str(value)+")\n"
 init+="    return 0\n\n"
 pseudo=init+(HERE/"record_schema.pseudo").read_text()
 constants=dict(RECORD_REQUEST=new_magic,INVALID=0xffffffff,NEED_WORKSPACE=0xfffffffe,ALL=(1<<64)-1,LAUNCHED=word("launched"))
 generated,names,proof=support.compile_delta(api,render(seed).encode(),aliases,pseudo,constants,"runtime_process_record")
 after=assemble(generated).as_dict();now={f["name"]:f for f in after["functions"]}
 changed=set(retained)|{"f40"}
 for n,f in old.items():
  if n not in changed:assert now[n]==f,n
 for n,k in retained.items():
  f=copy.deepcopy(now[k]);f["name"]=n;assert f==old[n],(n,k)
 restored=copy.deepcopy(now["f40"])
 for x in reversed([x for x in delta if x["function"]=="f40"]):
  b=next(b for b in restored["blocks"]if b["id"]==x["block"]);assert b["ops"][x["index"]]==x["after"];b["ops"][x["index"]]=x["before"]
 assert restored==old["f40"]
 inverse=copy.deepcopy(after);inverse["module"]=before["module"];inverse["functions"]=[]
 for f in before["functions"]:
  n=f["name"]
  if n in retained:z=copy.deepcopy(now[retained[n]]);z["name"]=n
  elif n=="f40":z=restored
  else:z=now[n]
  inverse["functions"].append(z)
 assert inverse==before and render(inverse).encode()==raw
 proof.update(schema="hepta.runtime.complete-record-schema-author.v1",constant_interpreter_whole_inverse_exact=True,constant_interpreter_delta=dict(before=move_before,after=move_after),original_target_commit="f3986ecaa99efcd38c99728113cc3406167ffbb3",aliases=names,original_inputs={n:dict(bytes=v[0],sha256=v[1])for n,v in PINS.items()},prior_source=support.identity(raw),whole_original_program_inverse_exact=True,retained_clones=retained,explicit_closed_delta=delta,record_parser_flag_insertion=dict(function=record_parse["name"],block="b19",ops=added),whole_record_declaration=dict(text=whole,**support.identity(whole.encode())),fields=fields,original_configuration_domain_workspaces_preserved=True,new_schema_region=[21632,23552],new_u128_scratch=[4096,4416],request=dict(magic="HPRCRQ01",header_bytes=40,operation_offset=8,operations=[1,2],type_offset=16,type=120,default_length_offset=24,default_length=0,json_length_offset=32,payload="original raw JobRecord bytes"),u128_domain_complete=True,raw_ignored_fields_retained=True,new_payload_cap=None,author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()),public_method_qualified=False)
 out.mkdir(parents=True,exist_ok=False)
 for name,b in [("process_record.hepta",generated),("process_record_composition.json",support.ENCODE(proof))]:
  p=out/name;p.write_bytes(b);p.chmod(0o644)
 print(json.dumps({k:proof[k]for k in ["source","functions","blocks","operations","whole_original_program_inverse_exact"]}),flush=True)
if __name__=="__main__":main()
