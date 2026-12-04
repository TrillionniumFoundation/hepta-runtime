#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author the exact f398 NativeJobEntries configuration successor."""
from pathlib import Path
import argparse,copy,hashlib,importlib.util,json,re,struct,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
PINS={
 "src/mcp/runtime/config.rs":(29552,"229b014811d8f79fdcf6b51da405db460a291af487cdb790827f2ba2dd2481bc"),
 "scripts/config_schema.py":(5675,"08d824139f405928b7f30f264158d4756d67daf7d8997aa97bff6e5b0601a6dc"),
 "authoring/public_publication_v1/source_support.py":(10613,"2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"),
 "native/config_json_span_rea.hepta":(237850,"ace597420cd04be87ae0a7a933c020bc1bca06938cfd560662057c1e0794a530"),
 "native/config_validation_span_hia_catalog_v1.hepta":(410970,"4a21d79f3307a2e77fa6bac513d2ca410ed0d9394759e159dd2c1bab9ac6ecee"),
 "native/config_identity_rea.hepta":(175003,"85d83510290b84243f03e45c22707d4403672bd9de764fcfd7923b5a30e2f0e6"),
 "native/rea_profiles_value.hepta":(222169,"807afc1aa25f13a2451c88c01abca2a9bea29e7b225830d2300f37abed478741")}
ROLES=["hia-job-entry","hia-job-submit","hia-job-observation","hia-job-cancel","hia-job-launch"]
FIELDS=["entry","submit","observation","cancel","launcher"]
KINDS={"json":("native/config_json_span_rea.hepta","f19","f38","f37","f6","f12",["f24"]),
 "validation":("native/config_validation_span_hia_catalog_v1.hepta","f71","f77","f76",None,None,["f74"]),
 "identity":("native/config_identity_rea.hepta","f32","f39","f38","f24","f26",["f18","f37"]),
 "rea_profiles_value":("native/rea_profiles_value.hepta","f40","f47","f46","f32",["f34","f52"],["f26","f45"])}
def module(name,path):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def static_memory(old,init,put,size=32768):
 memory=bytearray(size)
 def run(name,args):
  if name==put:
   assert 0<=args[1]<=len(memory)-8
   struct.pack_into("<Q",memory,args[1],args[2]);return 0
  f=old[name];assert len(f["blocks"])==1
  values=dict(zip([p["name"] for p in f["params"]],args));b=f["blocks"][0]
  for o in b["ops"]:
   a=[values[x] for x in o["args"]];v=None
   if o["op"]=="const":v=o["attrs"]["value"]
   elif o["op"]=="int.cast":v=a[0]
   elif o["op"]=="call":v=run(o["attrs"]["function"],a)
   elif o["op"]=="buffer.fill_range":memory[a[1]:a[1]+a[2]]=bytes([a[3]])*a[2]
   elif o["op"]=="buffer.store":memory[a[1]]=a[2]
   else:raise ValueError("nonconstant initializer "+repr(o))
   if o["out"]:values[o["out"][0]["name"]]=v
  return 0
 run(init,[None]);return memory
def puts(at,data):
 assert len(data)%8==0
 return "".join(f"    put(w,{at+i},{int.from_bytes(data[i:i+8],'little')})\n" for i in range(0,len(data),8))
def schema_pseudo(kind):
 text="def schema_init(w:mutbuf) -> u64:\n    retained_schema_init(w)\n    copy_range(w,w,18432,9456,760)\n    put(w,8256,18432)\n    put(w,8264,20)\n"
 # Existing nineteen physical Host fields retain their complete descriptor bytes.
 # New fields, headers, and names occupy previously unreferenced schema storage.
 data=bytearray(2048)
 def word(at,values):struct.pack_into("<"+"Q"*len(values),data,at-19200,*values)
 cursor=19904
 def name(value):
  nonlocal cursor
  raw=value.encode();at=cursor;data[at-19200:at-19200+len(raw)]=raw;cursor+=len(raw);return at,len(raw)
 n0,z0=name("native_jobs")
 # Host descriptor20 sits at19192, outside this zeroed extension block.
 native_desc=struct.pack("<5Q",n0,z0,1109,0,2)
 word(19456,[19600,5,31,1,0,0,0,0])
 word(19520,[19800,2,3,1,0,0,0,0])
 for i,n in enumerate(FIELDS):
  at,size=name(n);word(19600+40*i,[at,size,110,0,1])
 for i,n in enumerate(["executable","sha256"]):
  at,size=name(n);word(19800+40*i,[at,size,1,0,1])
 # Names must not overlap the final two descriptors.
 assert cursor<21248
 # Install only bounded explicit bytes, after proving the whole range was free.
 text+="    fill_range(w,19200,2048,0)\n"
 text+=puts(19192,native_desc)
 for at in range(19456,21248,8):
  value=data[at-19200:at-19200+8]
  if any(value):text+=puts(at,value)
 text+="    return 0\n"
 return text
def literal_pseudo():
 texts=ROLES+["native job transport requires Linux on host "+chr(96),chr(96),"native job profile for host "+chr(96)]
 text="def install_literals(w:mutbuf) -> u64:\n    retained_install_literals(w)\n"
 at=90112
 for i,value in enumerate(texts):
  raw=value.encode();padded=raw+bytes((-len(raw))%8)
  text+=f"    put(w,{45056+(256+i)*16},{at})\n    put(w,{45064+(256+i)*16},{len(raw)})\n"
  text+=puts(at,padded);at+=len(padded)
 for code,prefix in [(70,261),(71,263)]:
  text+=puts(65536+128*code,struct.pack("<5Q",2,prefix,1,262,0))
 text+="    return 0\n";return text
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ["runtime","hepta","output"]:p.add_argument("--"+name,type=Path,required=True)
 p.add_argument("--kind",choices=["all",*KINDS],default="all")
 a=p.parse_args();r=a.runtime.resolve(strict=True)
 for name,want in PINS.items():
  raw=(r/name).read_bytes();assert (len(raw),hashlib.sha256(raw).hexdigest())==want,name
 support=module("process_config_support",r/"authoring/public_publication_v1/source_support.py")
 api=support.tools(a.hepta);assemble,render=api[3:]
 out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 for kind,(source,init,put,get,node,serialize,types) in KINDS.items():
  if a.kind not in ["all",kind]:continue
  raw=(r/source).read_bytes();before=assemble(raw).as_dict();old={f["name"]:f for f in before["functions"]};seed=copy.deepcopy(before)
  memory=static_memory(old,init,put)
  assert struct.unpack_from("<2Q",memory,8256)==(9456,19)
  assert not any(memory[18432:21248])
  aliases={"schema_init":init,"put":put,"get":get};clones={};changed={init,*types};edits=[]
  def retain(original,alias):
   f=copy.deepcopy(old[original]);f["name"]="f"+str(len(seed["functions"]));seed["functions"].append(f);aliases[alias]=f["name"];clones[f["name"]]=original;return f
  retain(init,"retained_schema_init")
  pseudo=schema_pseudo(kind)
  for i,typ in enumerate(types):
   alias="schema_type" if i==0 else "identity_schema_type"
   aliases[alias]=typ;retain(typ,"retained_"+alias)
   pseudo+=f"\ndef {alias}(kind:u64) -> u64:\n    if kind == 109:\n        return 19456\n    if kind == 110:\n        return 19520\n    return retained_{alias}(kind)\n"
  if node is not None:
   aliases["node"]=node
   pseudo+="\ndef serialization_first(w:mutbuf,owner:u64) -> u64:\n    first=node(w,owner+16)\n    if node(w,owner) == 101:\n        return first+1216\n    return first\n\ndef serialization_next(w:mutbuf,frame:u64,child:u64) -> u64:\n    owner=get(w,frame)\n    first=node(w,owner+16)\n    if node(w,owner) == 101:\n        if child == first+1216:\n            return first\n        if child == first+1152:\n            return 0\n    return node(w,child+8)\n"
  if kind=="json":
   pseudo+="\ndef sequence_physical(kind:u64,index:u64) -> u64:\n    if kind == 101:\n        if index == 1:\n            return 20\n        return index-1\n    return index\n"
  if kind=="validation":
   literal_memory=static_memory(old,"f56",put,131072)
   assert not any(literal_memory[49152:49280]) and not any(literal_memory[74496:74752]) and not any(literal_memory[90112:90624])
   aliases.update(json.loads((r/"native/config_validation_composition.json").read_bytes())["function_names"])
   # Reapply successor aliases after loading the exact original author map.
   aliases["retained_schema_init"]=next(k for k,v in clones.items() if v==init)
   current=retain("f6","current_host_header");changed.add("f6")
   b=next(b for b in current["blocks"] if b["id"]=="b26")
   op=next(o for o in b["ops"] if o["out"]==[{"name":"v216","type":"bool"}])
   assert op==dict(op="compare.ne",args=["v214","v215"],attrs={},out=[dict(name="v216",type="bool")])
   edits.append(dict(function=current["name"],block="b26",before=copy.deepcopy(op),reason="f398 operator accepts admitted initial cwd"))
   op.clear();op.update(op="const",args=[],attrs=dict(value=False),out=[dict(name="v216",type="bool")])
   retain("f56","retained_install_literals");changed.add("f56")
   pseudo+="\n"+literal_pseudo()+"\n"+(HERE/"config_validation.pseudo").read_text()
  generated,names,proof=support.compile_delta(api,render(seed).encode(),aliases,pseudo,{},before["module"])
  # Three closed serialization call edges change traversal order only for Host.
  text=generated.decode()
  substitutions=[]
  if node is not None:
   for serializer in (serialize if isinstance(serialize,list) else [serialize]):
    match=re.search(r'^fn '+serializer+r'\(.*?(?=^fn |\Z)',text,re.M|re.S)
    section=match.group()
    for oldline,newline in [
     (f'  v72:u64 = call(v31,v71) {{"function":"{node}"}}',f'  v72:u64 = call(v31,v35) {{"function":"{names["serialization_first"]}"}}'),
     (f'  v399:u64 = call(v371,v398) {{"function":"{node}"}}',f'  v399:u64 = call(v371,v379,v382) {{"function":"{names["serialization_next"]}"}}'),
     (f'  v614:u64 = call(v598,v613) {{"function":"{node}"}}',f'  v614:u64 = call(v598,v606,v609) {{"function":"{names["serialization_next"]}"}}')]:
     assert section.count(oldline)==1,(kind,serializer,oldline);section=section.replace(oldline,newline);substitutions.append((oldline,newline))
    text=text[:match.start()]+section+text[match.end():]
    changed.add(serializer)
  if kind=="json":
   oldline="  jump b73(v1409,v1410,v1411,v1420,v1422,v1423,v1424,v1425,v1429,v1432,v1433)"
   newline=f'  v4096:u64 = call(v1424,v1429) {{"function":"{names["sequence_physical"]}"}}\n  jump b73(v1409,v1410,v1411,v1420,v1422,v1423,v1424,v1425,v4096,v1432,v1433)'
   assert text.count(oldline)==1;text=text.replace(oldline,newline);substitutions.append((oldline,newline));changed.add("f40")
  after=assemble(text.encode()).as_dict();generated,stats=support.checked_program(api,after);now={f["name"]:f for f in after["functions"]}
  for name,f in old.items():
   if name not in changed:assert now[name]==f,name
  for name,original in clones.items():
   restored=copy.deepcopy(now[name]);restored["name"]=original
   for edit in edits:
    if edit["function"]==name:
     b=next(b for b in restored["blocks"] if b["id"]==edit["block"])
     at=next(i for i,o in enumerate(b["ops"]) if o["out"]==edit["before"]["out"]);b["ops"][at]=edit["before"]
   assert restored==old[original],(name,original)
  inverse=copy.deepcopy(after);inverse["functions"]=[copy.deepcopy(old[f["name"]]) if f["name"] in changed else f for f in after["functions"] if f["name"] in old]
  assert render(inverse).encode()==raw
  proof["retained_exact_functions"]={k:v for k,v in proof["retained_exact_functions"].items() if k not in changed}
  proof.update(schema="hepta.runtime.native-jobs-config-author.v1",kind=kind,source=support.identity(generated),**stats,
   baseline=support.identity(raw),baseline_path=source,original_target_commit="f3986ecaa99efcd38c99728113cc3406167ffbb3",original_inputs={n:dict(bytes=v[0],sha256=v[1]) for n,v in PINS.items()},
   aliases=names,changed_functions=sorted(changed),whole_original_program_inverse_exact=True,retained_clones=clones,
   inverse_predicates=edits,closed_call_edge_substitutions=substitutions,host_physical_native_jobs_field=20,
   host_original_fields_preserved=list(range(1,20)),native_jobs_struct=109,native_job_pin_struct=110,
   rust_host_declaration_order=[20,*range(1,20)],role_basenames=ROLES,legacy_none_serialization_unchanged=True,
   author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()),
   public_config_installation_qualified=False)
  name="process_config_"+kind
  (out/(name+".hepta")).write_bytes(generated);(out/(name+"_composition.json")).write_bytes(support.ENCODE(proof))
  print(json.dumps(dict(kind=kind,source=proof["source"],**stats)),flush=True)
if __name__=="__main__":main()
